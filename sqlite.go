package browser

import (
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

//go:embed sqlite_schema.sql
var sqliteSchema string

// SQLiteSchema returns application-owned DDL. Apply it explicitly before
// construction. Configure durability and busy timeout on the application's
// connections; this package never changes PRAGMA settings or user_version.
// Timestamps are signed INTEGER Unix nanoseconds, never floating-point values.
func SQLiteSchema() string { return sqliteSchema }

// NewSQLiteStore validates existing tables without migrating or owning db.
// SQLite 3.35 or newer is required for UPDATE RETURNING.
func NewSQLiteStore(ctx context.Context, db *sql.DB) (*SQLiteStore, error) {
	if db == nil {
		return nil, errors.New("session database required")
	}
	backend := &sqliteStore{db: db}
	if err := backend.ready(ctx); err != nil {
		return nil, err
	}
	return &SQLiteStore{store: backend}, nil
}

type sqliteStore struct{ db *sql.DB }

func (s *sqliteStore) table(name string) string { return name }

func (s *sqliteStore) ready(ctx context.Context) error {
	for _, query := range []string{
		"SELECT cookie_digest, generation, status, csrf, proof, fresh_until, absolute_until, " +
			"refresh_cipher, refresh_state, refresh_owner FROM sso_example_sessions LIMIT 0",
		"SELECT state_digest, cookie_digest, generation, nonce, verifier_cipher, return_path, " +
			"expires_at, consumed FROM sso_example_logins LIMIT 0",
	} {
		if err := checkStoreColumns(ctx, s.db, query); err != nil {
			return err
		}
	}
	return nil
}

// BEGIN IMMEDIATE takes the write reservation before any deadline is sampled.
// One borrowed connection executes the entire transaction, including COMMIT;
// no operation obtains a second pool connection (MaxOpenConns(1) is supported).
type sqliteTx struct {
	conn *sql.Conn
	done bool
}

func (s *sqliteStore) beginImmediate(ctx context.Context) (*sqliteTx, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	for {
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err == nil {
			return &sqliteTx{conn: conn}, nil
		}
		var coded interface{ Code() int }
		if !errors.As(err, &coded) || (coded.Code()&255 != 5 && coded.Code()&255 != 6) {
			// A cancellation/driver error may leave the BEGIN outcome unknown.
			// Never return a possibly-open transaction to the caller's pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			_ = conn.Close()
			return nil, err
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = conn.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (tx *sqliteTx) Commit(ctx context.Context) error {
	if tx.done {
		return sql.ErrTxDone
	}
	_, err := tx.conn.ExecContext(ctx, "COMMIT")
	if err != nil {
		// An unconfirmed commit is not retried. Cleanup never replays an exchange.
		//nolint:contextcheck // Rollback uses a fresh one-second context after cancellation or an unknown COMMIT.
		_ = tx.Rollback()
		return err
	}
	tx.done = true
	return tx.conn.Close()
}

func (tx *sqliteTx) Rollback() error {
	if tx.done {
		return sql.ErrTxDone
	}
	tx.done = true
	// Request cancellation must not return an open transaction to the pool.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := tx.conn.ExecContext(ctx, "ROLLBACK")
	if err != nil {
		// Discard a connection whose transaction state cannot be confirmed.
		_ = tx.conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	closeErr := tx.conn.Close()
	if err != nil {
		return err
	}
	return closeErr
}

var sqliteParameter = regexp.MustCompile(`\$([0-9]+)`)

func sqliteQuery(query string, args []any) (string, []any, error) {
	values := make([]any, len(args), len(args)+1)
	for i, arg := range args {
		if value, ok := arg.(time.Time); ok {
			n, err := unixNanoseconds(value)
			if err != nil {
				return "", nil, err
			}
			values[i] = n
		} else {
			values[i] = arg
		}
	}
	query = sqliteParameter.ReplaceAllString(query, "?$1")
	query = strings.ReplaceAll(query, "LEAST(", "min(")
	if strings.Contains(query, "clock_timestamp()") {
		query = strings.ReplaceAll(query, "clock_timestamp()", fmt.Sprintf("?%d", len(values)+1))
		values = append(values, time.Now().UnixNano())
	}
	return query, values, nil
}

func (s *sqliteStore) execContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	query, args, err := sqliteQuery(query, args)
	if err != nil {
		return nil, err
	}
	// #nosec G701 -- Only fixed adapter SQL reaches this helper; sqliteQuery rewrites placeholders and binds all values.
	return s.db.ExecContext(ctx, query, args...)
}

func (s *sqliteStore) queryRowContext(ctx context.Context, query string, args ...any) nanosecondRow {
	query, args, err := sqliteQuery(query, args)
	if err != nil {
		return nanosecondRow{err: err}
	}
	// #nosec G701 -- Only fixed adapter SQL reaches this helper; sqliteQuery binds all values.
	return nanosecondRow{row: s.db.QueryRowContext(ctx, query, args...)}
}

func (tx *sqliteTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	query, args, err := sqliteQuery(query, args)
	if err != nil {
		return nil, err
	}
	return tx.conn.ExecContext(ctx, query, args...)
}

func (tx *sqliteTx) QueryRowContext(ctx context.Context, query string, args ...any) nanosecondRow {
	query, args, err := sqliteQuery(query, args)
	if err != nil {
		return nanosecondRow{err: err}
	}
	return nanosecondRow{row: tx.conn.QueryRowContext(ctx, query, args...)}
}
