package db

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type ActorContext struct {
	TenantID    string
	Clearance   int
	Departments []string
}

func NewPool(ctx context.Context, dsn string, minConns, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MinConns = minConns
	cfg.MaxConns = maxConns
	cfg.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// WithActorTx binds transaction-local RLS GUCs via set_config(..., true) so pooled connections never leak tenant state.
func WithActorTx(ctx context.Context, pool *pgxpool.Pool, ac ActorContext, timeoutMs int, fn func(pgx.Tx) error) error {
	if _, err := uuid.Parse(ac.TenantID); err != nil {
		return fmt.Errorf("invalid tenant_id UUID: %w", err)
	}
	if ac.Clearance < 1 || ac.Clearance > 3 {
		return fmt.Errorf("invalid clearance %d", ac.Clearance)
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		SELECT
			set_config('app.current_tenant_id', $1, true),
			set_config('app.current_clearance', $2, true),
			set_config('app.current_departments', $3, true),
			set_config('statement_timeout', $4, true)
	`, ac.TenantID, strconv.Itoa(ac.Clearance), strings.Join(ac.Departments, ","), strconv.Itoa(timeoutMs)+"ms")
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
