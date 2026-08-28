package config

import (
	"strings"
	"testing"
)

func TestDatabaseURLAssembly(t *testing.T) {
	c, err := Load(MapEnv(with(map[string]string{
		"POSTGRES_HOST": "db", "POSTGRES_USER": "ttpanel",
		"POSTGRES_PASSWORD": "p@ss:w/rd?", "POSTGRES_DB": "ttpanel",
	})))
	if err != nil {
		t.Fatal(err)
	}
	got := c.DatabaseURL()
	// Password special chars must be percent-encoded, or the DSN misparses.
	if strings.Contains(got, "p@ss:w/rd?") {
		t.Errorf("password not escaped in DSN: %s", got)
	}
	if !strings.HasPrefix(got, "postgres://") || !strings.Contains(got, "@db:5432/ttpanel") {
		t.Errorf("unexpected DSN shape: %s", got)
	}
}

func TestDatabaseURLRawWins(t *testing.T) {
	raw := "postgres://u:p@host:6432/mydb?sslmode=require"
	c, err := Load(MapEnv(with(map[string]string{"DATABASE_URL": raw})))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL() != raw {
		t.Errorf("DATABASE_URL not used verbatim: %s", c.DatabaseURL())
	}
}

func TestMissingPasswordRejected(t *testing.T) {
	m := with(map[string]string{})
	delete(m, "POSTGRES_PASSWORD")
	if _, err := Load(MapEnv(m)); err == nil || !strings.Contains(err.Error(), "POSTGRES_PASSWORD") {
		t.Errorf("expected POSTGRES_PASSWORD rejection, got %v", err)
	}
}
