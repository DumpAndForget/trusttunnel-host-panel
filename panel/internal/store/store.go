// Package store is the panel's data layer: pgx queries with transparent encryption.
package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver for goose
	"github.com/pressly/goose/v3"

	"tt-panel/internal/crypto"
	"tt-panel/internal/phrase"
)

//go:embed all:migrations
var migrationsFS embed.FS

type Store struct {
	pool        *pgxpool.Pool
	keys        *crypto.Keys
	field       *crypto.Field
	phraseWords int
}

type Option func(*Store)

func WithPhraseWords(n int) Option {
	return func(s *Store) {
		if n >= phrase.MinLength && n <= phrase.MaxLength {
			s.phraseWords = n
		}
	}
}

// Opens connection pool and runs migrations; enforces salt key-check.
func Open(ctx context.Context, dsn string, keys *crypto.Keys, opts ...Option) (*Store, error) {
	field, err := crypto.NewField(keys)
	if err != nil {
		return nil, err
	}

	if err := migrate(ctx, dsn); err != nil {
		return nil, err
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}

	s := &Store{pool: pool, keys: keys, field: field, phraseWords: phrase.DefaultLength}
	for _, opt := range opts {
		opt(s)
	}
	if err := s.checkSalt(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

func migrate(ctx context.Context, dsn string) error {
	goose.SetBaseFS(migrationsFS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("migrate open: %w", err)
	}
	defer db.Close()
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

func constantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Verifies salt matches database; fatal mismatch prevents data loss.
func (s *Store) checkSalt(ctx context.Context) error {
	want := s.keys.KeyCheck()

	var stored []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM key_check WHERE id = 1`).Scan(&stored)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, err = s.pool.Exec(ctx, `INSERT INTO key_check (id, value) VALUES (1, $1)`, want)
		if err != nil {
			return fmt.Errorf("record key-check: %w", err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read key-check: %w", err)
	}

	if !constantTimeEqual(stored, want) {
		return errors.New("PANEL_SALT does not match the salt this database was created with; " +
			"refusing to start (data encrypted under the original salt would be unreadable). " +
			"Restore the original PANEL_SALT, or start against an empty database")
	}
	return nil
}

var now = time.Now // Overridable in tests.
