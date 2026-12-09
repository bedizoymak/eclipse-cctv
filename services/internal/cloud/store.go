package cloud

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store wraps the PostgreSQL pool.
type Store struct {
	DB      *pgxpool.Pool
	auditMu sync.Mutex
}

// OpenStore connects and applies migrations. Only the extended query protocol is used
// (pgx default) — never simple-protocol mode.
func OpenStore(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("db config: %w", err)
	}
	cfg.MaxConns = 16
	var pool *pgxpool.Pool
	for i := 0; i < 30; i++ {
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				break
			}
			pool.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("db connect: %w", err)
	}
	s := &Store{DB: pool}
	return s, s.migrate(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.DB.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, n := range names {
		var exists bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=$1)`, n).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sql, _ := migrationsFS.ReadFile(n)
		tx, err := s.DB.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", n, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name) VALUES ($1)`, n); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

// NewToken returns a random 256-bit token (hex) and its SHA-256 hash.
func NewToken() (string, []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	t := hex.EncodeToString(b)
	return t, HashToken(t)
}

// HashToken hashes a token for storage/lookup.
func HashToken(t string) []byte {
	h := sha256.Sum256([]byte("eclipse-token-v1\n" + t))
	return h[:]
}

// ErrNotFound is returned when a row is missing.
var ErrNotFound = errors.New("not found")

// CreateOneTimeToken stores a hashed one-time token.
func (s *Store) CreateOneTimeToken(ctx context.Context, purpose string, account, user *string, ttl time.Duration) (string, error) {
	tok, h := NewToken()
	_, err := s.DB.Exec(ctx, `INSERT INTO one_time_tokens(token_hash,purpose,account_id,user_id,expires_at) VALUES ($1,$2,$3,$4,$5)`,
		h, purpose, account, user, time.Now().Add(ttl))
	return tok, err
}

// OneTimeToken is a redeemed token.
type OneTimeToken struct {
	AccountID *string
	UserID    *string
}

// RedeemOneTimeToken atomically marks a token used and returns its bindings.
func (s *Store) RedeemOneTimeToken(ctx context.Context, tx pgx.Tx, purpose, tok, usedBy string) (*OneTimeToken, error) {
	var t OneTimeToken
	err := tx.QueryRow(ctx, `UPDATE one_time_tokens SET used_at=now(), used_by=$3
		WHERE token_hash=$1 AND purpose=$2 AND used_at IS NULL AND expires_at > now()
		RETURNING account_id::text, user_id::text`, HashToken(tok), purpose, usedBy).Scan(&t.AccountID, &t.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

// CheckOneTimeToken verifies a token without consuming it.
func (s *Store) CheckOneTimeToken(ctx context.Context, purpose, tok string) (*OneTimeToken, error) {
	var t OneTimeToken
	err := s.DB.QueryRow(ctx, `SELECT account_id::text, user_id::text FROM one_time_tokens
		WHERE token_hash=$1 AND purpose=$2 AND used_at IS NULL AND expires_at > now()`, HashToken(tok), purpose).Scan(&t.AccountID, &t.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

// Audit appends a hash-chained audit record.
func (s *Store) Audit(ctx context.Context, account *string, actor, action, target, detail, ip string) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	var prev []byte
	err := s.DB.QueryRow(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if errors.Is(err, pgx.ErrNoRows) {
		prev = make([]byte, 32)
	} else if err != nil {
		return
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	acc := ""
	if account != nil {
		acc = *account
	}
	h := auditHash(prev, at, acc, actor, action, target, detail, ip)
	_, _ = s.DB.Exec(ctx, `INSERT INTO audit_log(at,account_id,actor,action,target,detail,ip,prev_hash,hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		at, account, actor, action, target, detail, ip, prev, h)
}

func auditHash(prev []byte, at time.Time, acc, actor, action, target, detail, ip string) []byte {
	m := sha256.New()
	m.Write(prev)
	for _, f := range []string{at.Format(time.RFC3339Nano), acc, actor, action, target, detail, ip} {
		fmt.Fprintf(m, "%d:%s\n", len(f), f)
	}
	return m.Sum(nil)
}

// AuditEntry is one audit row.
type AuditEntry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
	IP     string    `json:"ip"`
}

// VerifyAuditChain recomputes the full chain. Returns the first broken id (0 = intact).
func (s *Store) VerifyAuditChain(ctx context.Context) (int64, int, error) {
	rows, err := s.DB.Query(ctx, `SELECT id, at, coalesce(account_id::text,''), actor, action, target, detail, ip, prev_hash, hash FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	prev := make([]byte, 32)
	n := 0
	for rows.Next() {
		var id int64
		var at time.Time
		var acc, actor, action, target, detail, ip string
		var ph, h []byte
		if err := rows.Scan(&id, &at, &acc, &actor, &action, &target, &detail, &ip, &ph, &h); err != nil {
			return 0, n, err
		}
		n++
		if !slices.Equal(ph, prev) || !slices.Equal(h, auditHash(ph, at.UTC(), acc, actor, action, target, detail, ip)) {
			return id, n, nil
		}
		prev = h
	}
	return 0, n, rows.Err()
}
