package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"aegis-ai/internal/security"
)

type Tenant struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type VirtualKey struct {
	ID               string    `json:"id"`
	KeyPrefix        string    `json:"key_prefix"`
	Name             string    `json:"name"`
	TenantID         string    `json:"tenant_id"`
	Department       string    `json:"department"`
	Clearance        int       `json:"clearance"`
	AllowedModels    []string  `json:"allowed_models"`
	RPMLimit         int       `json:"rpm_limit"`
	MonthlyBudgetUSD float64   `json:"monthly_budget_usd"`
	SpentUSD         float64   `json:"spent_usd"`
	RiskScore        int       `json:"risk_score"`
	Revoked          bool      `json:"revoked"`
	CreatedAt        time.Time `json:"created_at"`
}

type ToolPolicy struct {
	ToolName    string `json:"tool_name"`
	RiskLevel   string `json:"risk_level"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

type ToolApproval struct {
	WorkflowID      string          `json:"workflow_id"`
	TraceID         string          `json:"trace_id"`
	TenantID        string          `json:"tenant_id"`
	ActorKeyPrefix  string          `json:"actor_key_prefix"`
	ActorName       string          `json:"actor_name"`
	ToolName        string          `json:"tool_name"`
	RiskLevel       string          `json:"risk_level"`
	ArgumentsMasked json.RawMessage `json:"arguments_masked"`
	Status          string          `json:"status"`
	Reviewer        string          `json:"reviewer"`
	DecisionNote    string          `json:"decision_note"`
	CreatedAt       time.Time       `json:"created_at"`
}

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }
func (s *Store) Pool() *pgxpool.Pool  { return s.pool }

func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Store) EnsureTenant(ctx context.Context, slug, name string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO tenants (slug, name) VALUES ($1, $2)
		ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
		RETURNING id::text
	`, slug, name).Scan(&id)
	return id, err
}

func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text, slug, name FROM tenants ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateVirtualKey(ctx context.Context, name, tenantID, dept string, clearance, rpm int, budget float64) (string, VirtualKey, error) {
	if dept == "" {
		dept = "general"
	}
	if clearance < 1 || clearance > 3 {
		clearance = 1
	}
	if rpm <= 0 {
		rpm = 60
	}
	if budget <= 0 {
		budget = 50
	}
	buf := make([]byte, 20)
	_, _ = rand.Read(buf)
	rawKey := "agw_live_" + hex.EncodeToString(buf)
	prefix := rawKey[:16] + "..."

	var vk VirtualKey
	err := s.pool.QueryRow(ctx, `
		INSERT INTO virtual_keys (key_hash, key_prefix, name, tenant_id, department, clearance, rpm_limit, monthly_budget_usd)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id::text, key_prefix, name, tenant_id::text, department, clearance, allowed_models, rpm_limit, monthly_budget_usd::float8, spent_usd::float8, risk_score, revoked, created_at
	`, HashKey(rawKey), prefix, name, tenantID, dept, clearance, rpm, budget).Scan(
		&vk.ID, &vk.KeyPrefix, &vk.Name, &vk.TenantID, &vk.Department, &vk.Clearance,
		&vk.AllowedModels, &vk.RPMLimit, &vk.MonthlyBudgetUSD, &vk.SpentUSD, &vk.RiskScore, &vk.Revoked, &vk.CreatedAt,
	)
	return rawKey, vk, err
}

func (s *Store) AuthenticateKey(ctx context.Context, rawKey string) (VirtualKey, error) {
	var vk VirtualKey
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, key_prefix, name, tenant_id::text, department, clearance, allowed_models,
		       rpm_limit, monthly_budget_usd::float8, spent_usd::float8, risk_score, revoked, created_at
		FROM virtual_keys WHERE key_hash = $1
	`, HashKey(rawKey)).Scan(
		&vk.ID, &vk.KeyPrefix, &vk.Name, &vk.TenantID, &vk.Department, &vk.Clearance,
		&vk.AllowedModels, &vk.RPMLimit, &vk.MonthlyBudgetUSD, &vk.SpentUSD, &vk.RiskScore, &vk.Revoked, &vk.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return VirtualKey{}, fmt.Errorf("invalid virtual key")
	}
	if err != nil {
		return VirtualKey{}, err
	}
	if vk.Revoked {
		return VirtualKey{}, fmt.Errorf("virtual key revoked")
	}
	return vk, nil
}

func (s *Store) ListVirtualKeys(ctx context.Context) ([]VirtualKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, key_prefix, name, tenant_id::text, department, clearance, allowed_models,
		       rpm_limit, monthly_budget_usd::float8, spent_usd::float8, risk_score, revoked, created_at
		FROM virtual_keys ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VirtualKey
	for rows.Next() {
		var vk VirtualKey
		if err := rows.Scan(
			&vk.ID, &vk.KeyPrefix, &vk.Name, &vk.TenantID, &vk.Department, &vk.Clearance,
			&vk.AllowedModels, &vk.RPMLimit, &vk.MonthlyBudgetUSD, &vk.SpentUSD, &vk.RiskScore, &vk.Revoked, &vk.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, vk)
	}
	return out, rows.Err()
}

func (s *Store) AddRiskScore(ctx context.Context, keyID string, delta int) {
	_, _ = s.pool.Exec(ctx, `UPDATE virtual_keys SET risk_score = risk_score + $1 WHERE id = $2`, delta, keyID)
}

func (s *Store) ChargeBudget(ctx context.Context, keyID string, costUSD float64) error {
	_, err := s.pool.Exec(ctx, `UPDATE virtual_keys SET spent_usd = spent_usd + $1 WHERE id = $2`, costUSD, keyID)
	return err
}

func (s *Store) RevokeKey(ctx context.Context, id string, revoked bool) error {
	_, err := s.pool.Exec(ctx, `UPDATE virtual_keys SET revoked = $1 WHERE id = $2`, revoked, id)
	return err
}

func (s *Store) LoadPolicies(ctx context.Context) (map[string]security.PolicyRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT rule_id, category, name, action, enabled, pattern FROM security_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]security.PolicyRule)
	for rows.Next() {
		var r security.PolicyRule
		var act string
		if err := rows.Scan(&r.RuleID, &r.Category, &r.Name, &act, &r.Enabled, &r.Pattern); err != nil {
			return nil, err
		}
		r.Action = security.Action(act)
		out[r.RuleID] = r
	}
	return out, rows.Err()
}

func (s *Store) UpdatePolicy(ctx context.Context, ruleID, action string, enabled bool, pattern string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE security_policies SET action=$1, enabled=$2, pattern=$3, updated_at=now() WHERE rule_id=$4
	`, action, enabled, pattern, ruleID)
	return err
}

func (s *Store) GetToolPolicy(ctx context.Context, toolName string) (ToolPolicy, error) {
	var tp ToolPolicy
	err := s.pool.QueryRow(ctx, `
		SELECT tool_name, risk_level, description, enabled FROM tool_policies WHERE tool_name = $1
	`, toolName).Scan(&tp.ToolName, &tp.RiskLevel, &tp.Description, &tp.Enabled)
	return tp, err
}

func (s *Store) ListToolPolicies(ctx context.Context) ([]ToolPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT tool_name, risk_level, description, enabled FROM tool_policies ORDER BY tool_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolPolicy
	for rows.Next() {
		var tp ToolPolicy
		if err := rows.Scan(&tp.ToolName, &tp.RiskLevel, &tp.Description, &tp.Enabled); err != nil {
			return nil, err
		}
		out = append(out, tp)
	}
	return out, rows.Err()
}

func (s *Store) CreateToolApproval(ctx context.Context, a ToolApproval) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO tool_approvals (workflow_id, trace_id, tenant_id, actor_key_prefix, actor_name, tool_name, risk_level, arguments_masked, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`, a.WorkflowID, a.TraceID, a.TenantID, a.ActorKeyPrefix, a.ActorName, a.ToolName, a.RiskLevel, a.ArgumentsMasked, a.Status)
	return err
}

func (s *Store) UpdateToolApproval(ctx context.Context, wfID, status, reviewer, note string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE tool_approvals SET status=$1, reviewer=$2, decision_note=$3, updated_at=now() WHERE workflow_id=$4
	`, status, reviewer, note, wfID)
	return err
}

func (s *Store) ListToolApprovals(ctx context.Context) ([]ToolApproval, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT workflow_id, trace_id::text, tenant_id::text, actor_key_prefix, actor_name,
		       tool_name, risk_level, arguments_masked, status, reviewer, decision_note, created_at
		FROM tool_approvals ORDER BY created_at DESC LIMIT 50
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolApproval
	for rows.Next() {
		var a ToolApproval
		if err := rows.Scan(&a.WorkflowID, &a.TraceID, &a.TenantID, &a.ActorKeyPrefix, &a.ActorName, &a.ToolName, &a.RiskLevel, &a.ArgumentsMasked, &a.Status, &a.Reviewer, &a.DecisionNote, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetCachedResponse(ctx context.Context, tenantID, model, prompt string) ([]byte, bool) {
	key := HashKey(tenantID + "|" + model + "|" + prompt)
	var raw []byte
	err := s.pool.QueryRow(ctx, `UPDATE response_cache SET hit_count = hit_count + 1 WHERE cache_key = $1 RETURNING response_json`, key).Scan(&raw)
	return raw, err == nil
}

func (s *Store) PutCachedResponse(ctx context.Context, tenantID, model, prompt string, resp []byte) {
	if !json.Valid(resp) {
		return
	}
	key := HashKey(tenantID + "|" + model + "|" + prompt)
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO response_cache (cache_key, tenant_id, model, response_json) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING
	`, key, tenantID, model, resp)
}
