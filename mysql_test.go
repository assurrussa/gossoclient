package browser

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func testMySQLStore(t *testing.T, maxOpen int) (conformanceStore, func() conformanceStore) {
	t.Helper()
	dsn := os.Getenv("SSO_TEST_MYSQL_DATABASE")
	if dsn == "" {
		t.Skip("SSO_TEST_MYSQL_DATABASE required for durable MySQL tests")
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("invalid MySQL test database configuration")
	}
	cfg.DBName = ""
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal("invalid MySQL test connector")
	}
	base := sql.OpenDB(connector)
	t.Cleanup(func() { _ = base.Close() })
	secret, err := randomSecret()
	if err != nil {
		t.Fatal(err)
	}
	name := "sso_test_" + hex.EncodeToString([]byte(secret)[:12])
	// #nosec G202 -- Database name consists of a fixed prefix and generated hex characters.
	if _, err := base.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// #nosec G202 -- Only the random database created by this fixture is removed.
		_, _ = base.ExecContext(context.Background(), "DROP DATABASE "+name)
	})
	cfg.DBName = name
	if cfg.Params == nil {
		cfg.Params = make(map[string]string)
	}
	// Exercise the backend with a non-UTC session zone; its deadlines are UTC.
	cfg.Params["time_zone"] = "'+05:00'"
	open := func() conformanceStore {
		dbConnector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal("invalid MySQL test connector")
		}
		db := sql.OpenDB(dbConnector)
		db.SetMaxOpenConns(maxOpen)
		t.Cleanup(func() { _ = db.Close() })
		return conformanceStore{
			sessionStorage: &mysqlStore{db: db}, db: db,
			updateGenerationSQL: "UPDATE sso_example_sessions SET generation=? WHERE cookie_digest=?",
		}
	}
	store := open()
	if _, err := NewMySQLStore(t.Context(), store.db); err == nil {
		t.Fatal("missing application schema accepted")
	}
	for statement := range strings.SplitSeq(MySQLSchema(), ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := store.db.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	selected, err := NewMySQLStore(t.Context(), store.db)
	if err != nil {
		t.Fatal(err)
	}
	store.sessionStorage = snapshotStore(selected)
	return store, open
}

func TestMySQLWaitThenExpire(t *testing.T) {
	store, _ := testMySQLStore(t, 2)
	const id = "mysql-expiring"
	until := time.Now().Add(500 * time.Millisecond)
	if err := store.create(t.Context(), id, "csrf", until); err != nil {
		t.Fatal(err)
	}
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var locked string
	err = tx.QueryRowContext(t.Context(), "SELECT cookie_digest FROM sso_example_sessions WHERE cookie_digest=? FOR UPDATE", id).
		Scan(&locked)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		l := login{
			State: conformanceState, SessionID: id, Nonce: conformanceNonce,
			Verifier: []byte("verifier"), ReturnPath: "/", Expires: until,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		result <- store.begin(ctx, &l)
	}()
	time.Sleep(time.Until(until.Add(20 * time.Millisecond)))
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, errFenced) {
		t.Fatal("pre-lock timestamp revived session", err)
	}
}
