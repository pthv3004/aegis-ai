package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Entry struct {
	TraceID           string     `json:"trace_id"`
	TenantID          string     `json:"tenant_id"`
	KeyPrefix         string     `json:"key_prefix"`
	KeyName           string     `json:"key_name"`
	ActorPseudonym    string     `json:"actor_pseudonym"`
	Department        string     `json:"department"`
	Model             string     `json:"model"`
	Provider          string     `json:"provider"`
	ActivityType      string     `json:"activity_type"`
	Severity          string     `json:"severity"`
	Action            string     `json:"action"`
	Rules             []string   `json:"rules_triggered"`
	Citations         []string   `json:"citations"`
	UngroundedWarning bool       `json:"ungrounded_warning"`
	MaskedSnippet     string     `json:"masked_snippet"`
	RequestSHA256     string     `json:"request_sha256"`
	PromptTokens      int        `json:"prompt_tokens"`
	OutputTokens      int        `json:"output_tokens"`
	CostUSD           float64    `json:"cost_usd"`
	LatencyMs         float64    `json:"latency_ms"`
	SnippetExpiresAt  *time.Time `json:"snippet_expires_at,omitempty"`
}

// Keyring supports HMAC secret rotation without invalidating historical audit entries.
type Keyring struct {
	ActiveID string
	Keys     map[string][]byte
}

func DefaultKeyring() Keyring {
	return Keyring{
		ActiveID: "k1",
		Keys: map[string][]byte{
			"k1": []byte("aegis-dev-hmac-secret-k1-change-in-prod"),
			"k2": []byte("aegis-dev-hmac-secret-k2-rotated"),
		},
	}
}

func computeHMAC(secret []byte, prevHash, traceID, tenantID, action, snippet, reqHash string) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s", prevHash, traceID, tenantID, action, snippet, reqHash)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil))
}

func Pseudonymize(secret []byte, email string) string {
	if email == "" {
		return "emp_anonymous"
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(email))
	return "emp_" + hex.EncodeToString(mac.Sum(nil))[:10]
}

// Append writes a WORM, HMAC-SHA256 hash-chained audit entry.
// SEC-07: Clean requests (ALLOWED / CACHE_HIT) NEVER store prompt content (MaskedSnippet = "").
func Append(ctx context.Context, pool *pgxpool.Pool, kr Keyring, e Entry) error {
	if e.TraceID == "" {
		e.TraceID = uuid.NewString()
	}
	if e.Rules == nil {
		e.Rules = []string{}
	}
	if e.Citations == nil {
		e.Citations = []string{}
	}
	if e.Department == "" {
		e.Department = "general"
	}
	if e.Provider == "" {
		e.Provider = "primary"
	}
	if e.ActivityType == "" {
		e.ActivityType = "chat"
	}
	if e.Severity == "" {
		e.Severity = "LOW"
	}

	// SEC-07: Zero-content logging for clean requests (Works Council / GDPR Art. 5)
	if e.Action == "ALLOWED" || e.Action == "CACHE_HIT" {
		e.MaskedSnippet = ""
		e.SnippetExpiresAt = nil
	} else if e.MaskedSnippet != "" && e.SnippetExpiresAt == nil {
		exp := time.Now().UTC().Add(30 * 24 * time.Hour)
		e.SnippetExpiresAt = &exp
	}

	keyID := kr.ActiveID
	secret, ok := kr.Keys[keyID]
	if !ok {
		return fmt.Errorf("unknown active hmac key %q", keyID)
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(90210)`); err != nil {
		return err
	}

	prevHash := "GENESIS"
	err = tx.QueryRow(ctx, `SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&prevHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	entryHash := computeHMAC(secret, prevHash, e.TraceID, e.TenantID, e.Action, e.MaskedSnippet, e.RequestSHA256)
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			trace_id, tenant_id, key_prefix, key_name, actor_pseudonym, department,
			model, provider, activity_type, severity, action,
			rules_triggered, citations, ungrounded_warning, masked_snippet,
			request_sha256, prev_hash, entry_hash, hmac_key_id, snippet_expires_at,
			prompt_tokens, output_tokens, cost_usd, latency_ms
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)
	`, e.TraceID, e.TenantID, e.KeyPrefix, e.KeyName, e.ActorPseudonym, e.Department,
		e.Model, e.Provider, e.ActivityType, e.Severity, e.Action,
		e.Rules, e.Citations, e.UngroundedWarning, e.MaskedSnippet,
		e.RequestSHA256, prevHash, entryHash, keyID, e.SnippetExpiresAt,
		e.PromptTokens, e.OutputTokens, e.CostUSD, e.LatencyMs)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VerifyChain validates the full HMAC-SHA256 chain across rotated hmac_key_id values.
func VerifyChain(ctx context.Context, pool *pgxpool.Pool, kr Keyring) (bool, int64, int64, error) {
	rows, err := pool.Query(ctx, `
		SELECT id, trace_id::text, tenant_id::text, action, masked_snippet, request_sha256, prev_hash, entry_hash, hmac_key_id
		FROM audit_logs
		ORDER BY id ASC
	`)
	if err != nil {
		return false, 0, 0, err
	}
	defer rows.Close()

	expectedPrev := "GENESIS"
	var count int64
	for rows.Next() {
		count++
		var id int64
		var traceID, tenantID, action, snippet, reqHash, prevHash, entryHash, keyID string
		if err := rows.Scan(&id, &traceID, &tenantID, &action, &snippet, &reqHash, &prevHash, &entryHash, &keyID); err != nil {
			return false, id, count, err
		}
		if prevHash != expectedPrev {
			return false, id, count, nil
		}
		secret, ok := kr.Keys[keyID]
		if !ok {
			return false, id, count, fmt.Errorf("missing hmac key %q for row %d", keyID, id)
		}
		if computeHMAC(secret, prevHash, traceID, tenantID, action, snippet, reqHash) != entryHash {
			return false, id, count, nil
		}
		expectedPrev = entryHash
	}
	return true, 0, count, rows.Err()
}
