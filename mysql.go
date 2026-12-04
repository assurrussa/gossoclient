package browser

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"time"
)

//go:embed mysql_schema.sql
var mysqlSchema string

// MySQLStore borrows an application-owned MySQL database and performs no
// migrations or connection lifecycle changes.
type MySQLStore struct{ store *mysqlStore }

func (s *MySQLStore) sessionStore() sessionStorage {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	v := *s.store
	return &v
}

// MySQLSchema returns the application-owned DDL. Apply its statements to a
// dedicated database explicitly before construction. MySQL 8.0.16+ and InnoDB
// are required. Timestamps are signed BIGINT Unix nanoseconds.
func MySQLSchema() string { return mysqlSchema }

// NewMySQLStore validates existing tables without migrating or owning db.
func NewMySQLStore(ctx context.Context, db *sql.DB) (*MySQLStore, error) {
	if db == nil {
		return nil, errors.New("session database required")
	}
	backend := &mysqlStore{db: db}
	if err := backend.ready(ctx); err != nil {
		return nil, err
	}
	return &MySQLStore{store: backend}, nil
}

type mysqlStore struct{ db *sql.DB }

// Sample UTC statement time after taking all row locks. TIMESTAMPDIFF returns
// integer microseconds using UTC wall time independently of the session zone.
const mysqlNow = "TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', UTC_TIMESTAMP(6)) * 1000"

const mysqlSessionSelect = `
SELECT cookie_digest, generation, status, csrf, proof, fresh_until, absolute_until,
refresh_cipher, refresh_state, refresh_owner FROM sso_example_sessions`

const mysqlEndSession = `
UPDATE sso_example_sessions SET generation=generation+1, status='ended', proof=NULL,
fresh_until=NULL, refresh_cipher=NULL, refresh_state='none', refresh_owner=''
WHERE cookie_digest=? AND generation=?`

func (s *mysqlStore) ready(ctx context.Context) error {
	var tables int
	if err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM information_schema.tables
WHERE table_schema=DATABASE() AND engine='InnoDB'
AND table_name IN ('sso_example_sessions','sso_example_logins')
`).Scan(&tables); err != nil {
		return err
	}
	if tables != 2 {
		return errors.New("apply the app-owned mysql_schema.sql before startup")
	}
	for _, query := range []string{
		mysqlSessionSelect + " LIMIT 0",
		"SELECT state_digest, cookie_digest, generation, nonce, verifier_cipher, return_path, " +
			"expires_at, consumed FROM sso_example_logins LIMIT 0",
	} {
		if err := checkStoreColumns(ctx, s.db, query); err != nil {
			return err
		}
	}
	return nil
}

func (s *mysqlStore) create(ctx context.Context, id, csrf string, until time.Time) error {
	deadline, err := unixNanoseconds(until)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO sso_example_sessions(cookie_digest, status, csrf, absolute_until) VALUES(?, 'pending', ?, ?)
`, id, csrf, deadline)
	return err
}

func (s *mysqlStore) load(ctx context.Context, id string) (session, error) {
	return loadNanosecondSession(nanosecondRow{row: s.db.QueryRowContext(ctx,
		mysqlSessionSelect+" WHERE cookie_digest=?", id)})
}

func (s *mysqlStore) lockSession(ctx context.Context, id string) (*sql.Tx, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, 0, err
	}
	var generation int64
	err = tx.QueryRowContext(ctx, `
SELECT generation FROM sso_example_sessions WHERE cookie_digest=? FOR UPDATE
`, id).Scan(&generation)
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, 0, errFenced
		}
		return nil, 0, err
	}
	return tx, generation, nil
}

func (s *mysqlStore) begin(ctx context.Context, l *login) error {
	deadline, err := unixNanoseconds(l.Expires)
	if err != nil {
		return err
	}
	tx, gen, err := s.lockSession(ctx, l.SessionID)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
UPDATE sso_example_sessions SET generation=generation+1, status='pending', proof=NULL, fresh_until=NULL,
refresh_cipher=NULL, refresh_state='none', refresh_owner='' WHERE cookie_digest=? AND status<>'ended'
AND absolute_until>`+mysqlNow+` AND ?>`+mysqlNow, l.SessionID, deadline)
	if err := changed(result, err); err != nil {
		return err
	}
	l.Generation = gen + 1
	_, err = tx.ExecContext(ctx, `
INSERT INTO sso_example_logins(state_digest, cookie_digest, generation, nonce, verifier_cipher, return_path, expires_at)
VALUES(?, ?, ?, ?, ?, ?, ?)
`, l.State, l.SessionID, l.Generation, l.Nonce, l.Verifier, l.ReturnPath, deadline)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *mysqlStore) claimLogin(ctx context.Context, state, id string) (login, error) {
	tx, gen, err := s.lockSession(ctx, id)
	if err != nil {
		return login{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var l login
	row := nanosecondRow{row: tx.QueryRowContext(ctx, `
SELECT state_digest, cookie_digest, generation, nonce, verifier_cipher, return_path, expires_at
FROM sso_example_logins WHERE state_digest=? AND cookie_digest=? AND generation=? AND consumed=false FOR UPDATE
`, state, id, gen)}
	if err := row.Scan(&l.State, &l.SessionID, &l.Generation, &l.Nonce, &l.Verifier, &l.ReturnPath, &l.Expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return login{}, errFenced
		}
		return login{}, err
	}
	result, err := tx.ExecContext(ctx, `
UPDATE sso_example_logins SET consumed=true WHERE state_digest=? AND expires_at>`+mysqlNow+`
AND EXISTS (SELECT 1 FROM sso_example_sessions WHERE cookie_digest=? AND status='pending'
AND absolute_until>`+mysqlNow+`)`, state, id)
	if err := changed(result, err); err != nil {
		return login{}, err
	}
	if err := tx.Commit(); err != nil {
		return login{}, err
	}
	return l, nil
}

type mysqlProofData struct {
	json            []byte
	fresh, absolute int64
}

func mysqlProof(p identity, loginGeneration int64) (mysqlProofData, error) {
	proof, err := json.Marshal(storedProof{Identity: p, LoginGeneration: loginGeneration})
	if err != nil {
		return mysqlProofData{}, err
	}
	fresh, err := unixNanoseconds(p.FreshUntil)
	if err != nil {
		return mysqlProofData{}, err
	}
	absolute, err := unixNanoseconds(p.AbsoluteUntil)
	if err != nil {
		return mysqlProofData{}, err
	}
	return mysqlProofData{json: proof, fresh: fresh, absolute: absolute}, nil
}

func (s *mysqlStore) installLogin(ctx context.Context, l login, p identity, cipher []byte) error {
	proof, err := mysqlProof(p, l.Generation)
	if err != nil {
		return err
	}
	deadline, err := unixNanoseconds(l.Expires)
	if err != nil {
		return err
	}
	tx, _, err := s.lockSession(ctx, l.SessionID)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
UPDATE sso_example_sessions SET status='active', proof=?, fresh_until=?,
absolute_until=LEAST(absolute_until, ?), refresh_cipher=?, refresh_state='ready', refresh_owner=''
WHERE cookie_digest=? AND generation=? AND status='pending'
AND absolute_until>`+mysqlNow+` AND ?>`+mysqlNow+` AND ?>`+mysqlNow,
		proof.json, proof.fresh, proof.absolute, cipher, l.SessionID, l.Generation, proof.fresh, deadline)
	if err := changed(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *mysqlStore) claimRefresh(ctx context.Context, v session, owner string) (bool, error) {
	tx, _, err := s.lockSession(ctx, v.ID)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
UPDATE sso_example_sessions SET refresh_state='claimed', refresh_owner=?
WHERE cookie_digest=? AND generation=? AND status='active' AND refresh_state='ready'
AND absolute_until>`+mysqlNow, owner, v.ID, v.Generation)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *mysqlStore) installRefresh(ctx context.Context, v session, owner string, p identity, cipher []byte) error {
	proof, err := mysqlProof(p, v.LoginGeneration)
	if err != nil {
		return err
	}
	tx, _, err := s.lockSession(ctx, v.ID)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `
UPDATE sso_example_sessions SET generation=generation+1, proof=?, fresh_until=?, refresh_cipher=?,
absolute_until=LEAST(absolute_until, ?), refresh_state='ready', refresh_owner=''
WHERE cookie_digest=? AND generation=? AND refresh_owner=? AND refresh_state='claimed' AND status='active'
AND absolute_until>`+mysqlNow+` AND ?>`+mysqlNow+` AND ?>`+mysqlNow,
		proof.json, proof.fresh, cipher, proof.absolute, v.ID, v.Generation, owner, proof.fresh, proof.absolute)
	if err := changed(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *mysqlStore) uncertain(ctx context.Context, v session, owner string) error {
	result, err := s.db.ExecContext(ctx, `
UPDATE sso_example_sessions SET refresh_state='uncertain', refresh_cipher=NULL, refresh_owner=''
WHERE cookie_digest=? AND generation=? AND refresh_owner=? AND refresh_state='claimed' AND status='active'
`, v.ID, v.Generation, owner)
	return changed(result, err)
}

func (s *mysqlStore) end(ctx context.Context, id string, expected *int64) error {
	if expected != nil {
		return changed(s.db.ExecContext(ctx, mysqlEndSession, id, *expected))
	}
	tx, gen, err := s.lockSession(ctx, id)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := changed(tx.ExecContext(ctx, mysqlEndSession, id, gen)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *mysqlStore) endLocal(ctx context.Context, v session) error {
	return changed(s.db.ExecContext(ctx, mysqlEndSession+" AND status=? AND status<>'active'", v.ID, v.Generation, v.Status))
}

func (s *mysqlStore) endBinding(ctx context.Context, b Binding) (session, error) {
	tx, _, err := s.lockSession(ctx, b.Reference)
	if err != nil {
		return session{}, err
	}
	defer func() { _ = tx.Rollback() }()
	v, err := loadNanosecondSession(nanosecondRow{row: tx.QueryRowContext(ctx,
		mysqlSessionSelect+" WHERE cookie_digest=?", b.Reference)})
	if err != nil {
		return session{}, err
	}
	if v.Status != sessionActive || !matchesLogoutBinding(v, b) || b.Generation > v.Generation {
		return session{}, errFenced
	}
	if err := changed(tx.ExecContext(ctx, mysqlEndSession, v.ID, v.Generation)); err != nil {
		return session{}, err
	}
	if err := tx.Commit(); err != nil {
		return session{}, err
	}
	return v, nil
}
