//go:build cgo
// +build cgo

package sql

import (
	"database/sql"
	"log/slog"
	"slices"
	"testing"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func TestMigrate(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	logger := slog.New(slog.DiscardHandler)

	errCheck := func(err error) bool {
		sqlErr, ok := err.(sqlite3.Error)
		if !ok {
			return false
		}
		return sqlErr.ExtendedCode == sqlite3.ErrConstraintUnique
	}

	var sqliteMigrations []migration
	for _, m := range migrations {
		if m.flavor == nil || m.flavor == &flavorSQLite3 {
			sqliteMigrations = append(sqliteMigrations, m)
		}
	}

	c := &conn{db, &flavorSQLite3, logger, errCheck}
	for _, want := range []int{len(sqliteMigrations), 0} {
		got, err := c.migrate()
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("expected %d migrations, got %d", want, got)
		}
	}
}

// Upstream and v2.46+sylr applied different migrations at the same position.
func TestMigratePictureAndConnectorData(t *testing.T) {
	for name, last := range map[string]migration{
		"upstream": {stmts: []string{"alter table auth_session add column connector_data bytea;"}},
		"v2.46+sylr": {stmts: []string{
			"alter table auth_code add column claims_picture text not null default '';",
			"alter table auth_request add column claims_picture text not null default '';",
			"alter table refresh_token add column claims_picture text not null default '';",
			"alter table user_identity add column claims_picture text not null default '';",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			db, err := sql.Open("sqlite3", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			c := &conn{db: db, flavor: &flavorSQLite3, logger: slog.New(slog.DiscardHandler)}
			old := append(slices.Clone(migrations[:len(migrations)-2]), last)
			if _, err := c.migrateWith(old); err != nil {
				t.Fatal(err)
			}
			for _, want := range []int{1, 0} {
				got, err := c.migrate()
				if err != nil || got != want {
					t.Fatalf("migrations = %d, want %d, err = %v", got, want, err)
				}
			}
			for _, query := range []string{
				"select connector_data from auth_session",
				"select claims_picture from auth_code",
				"select claims_picture from auth_request",
				"select claims_picture from refresh_token",
				"select claims_picture from user_identity",
			} {
				if _, err := db.Exec(query); err != nil {
					t.Errorf("%s: %v", query, err)
				}
			}
		})
	}
}
