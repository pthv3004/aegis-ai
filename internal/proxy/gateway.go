package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/cache"
	"aegis-ai/internal/config"
	"aegis-ai/internal/db"
	"aegis-ai/internal/providers"
	"aegis-ai/internal/rag"
	"aegis-ai/internal/ratelimit"
	"aegis-ai/internal/security"
	"aegis-ai/internal/store"
)

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ChatRequest struct {
	Model          string        `json:"model"`
	UseRAG         bool          `json:"use_rag,omitempty"`
	Stream         bool          `json:"stream,omitempty"`
	AllowedRegions []string      `json:"allowed_regions,omitempty"`
	RequireZDR     bool          `json:"require_zdr,omitempty"`
	Messages       []ChatMessage `json:"messages"`
}

type Gateway struct {
	cfg         config.Config
	store       *store.Store
	rag         *rag.Service
	limiter     *ratelimit.Limiter
	router      *providers.Router
	rdb         *redis.Client
	policyCache *cache.L1Cache[map[string]security.PolicyRule]
	metrics     *Metrics
}

func NewGateway(cfg config.Config, st *store.Store, ragSvc *rag.Service, lim *ratelimit.Limiter) *Gateway {
	router := providers.NewRouter(
		providers.NewOpenAIAdapter(cfg.OpenAIBaseURL, cfg.OpenAIAPIKey, "US", false),
		providers.NewAnthropicAdapter(cfg.AnthropicBaseURL, cfg.AnthropicAPIKey, "US", true),
		providers.NewGeminiAdapter(cfg.GeminiBaseURL, cfg.GeminiAPIKey, "US", true),
		providers.NewOllamaAdapter(cfg.OllamaBaseURL),
	)
	return &Gateway{
		cfg:         cfg,
		store:       st,
		rag:         ragSvc,
		limiter:     lim,
		router:      router,
		policyCache: cache.NewL1[map[string]security.PolicyRule](30 * time.Second),
		metrics:     &Metrics{},
	}
}

func (g *Gateway) SetRouter(r *providers.Router) { g.router = r }
func (g *Gateway) SetRedis(rdb *redis.Client)    { g.rdb = rdb }
func (g *Gateway) PrimaryCB() *providers.CircuitBreaker { return g.router.PrimaryBreaker() }
func (g *Gateway) HandleMetrics(w http.ResponseWriter, r *http.Request) {
	g.metrics.HandleMetrics(w, r)
}

func (g *Gateway) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := g.store.Pool().Ping(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "db_unready", err.Error())
		return
	}
	if g.rdb != nil {
		if err := g.rdb.Ping(ctx).Err(); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "redis_unready", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "plane": "data"})
}

func (g *Gateway) StartInvalidationListener(ctx context.Context, rdb *redis.Client) {
	if rdb == nil {
		return
	}
	sub := rdb.Subscribe(ctx, cache.InvalidateChannel)
	go func() {
		defer sub.Close()
		ch := sub.Channel()
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				if strings.Contains(msg.Payload, `"policy"`) || strings.Contains(msg.Payload, `"all"`) {
					g.policyCache.Clear()
				}
			}
		}
	}()
}

func (g *Gateway) loadPoliciesCached(ctx context.Context) (map[string]security.PolicyRule, error) {
	if p, ok := g.policyCache.Get("active"); ok {
		return p, nil
	}
	p, err := g.store.LoadPolicies(ctx)
	if err != nil {
		return nil, err
	}
	g.policyCache.Set("active", p)
	return p, nil
}

func (g *Gateway) HandleInspect(w http.ResponseWriter, r *http.Request) {
	traceID := uuid.NewString()
	w.Header().Set("X-Trace-ID", traceID)
	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if rawKey == "" {
		writeErr(w, http.StatusUnauthorized, "missing_api_key", "Authorization: Bearer agw_... required")
		return
	}
	vk, err := g.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid_api_key", err.Error())
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "malformed JSON")
		return
	}
	policies, err := g.loadPoliciesCached(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "policy_error", "failed to load policies")
		return
	}
	res := security.ScanAndSanitize(body.Text, policies)
	action := "ALLOWED"
	if res.Blocked {
		action = "BLOCKED"
	} else if res.Redacted {
		action = "REDACTED"
	}
	_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
		Model: "dlp-inspect", Action: action, Rules: res.TriggeredRules,
		MaskedSnippet: res.MaskedSnippet, RequestSHA256: sha256Hex(body.Text),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"trace_id":        traceID,
		"blocked":         res.Blocked,
		"redacted":        res.Redacted,
		"severity":        res.Severity,
		"sanitized_text":  res.SanitizedText,
		"masked_snippet":  res.MaskedSnippet,
		"triggered_rules": res.TriggeredRules,
	})
}

func (g *Gateway) HandleChatCompletions(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	g.metrics.RequestsTotal.Add(1)
	defer func() { g.metrics.LatencyMsSum.Add(int64(msSince(start))) }()

	traceID := uuid.NewString()
	w.Header().Set("X-Trace-ID", traceID)

	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if rawKey == "" {
		writeErr(w, http.StatusUnauthorized, "missing_api_key", "Authorization: Bearer agw_... required")
		return
	}
	vk, err := g.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid_api_key", err.Error())
		return
	}

	var req ChatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "malformed JSON")
		return
	}
	if req.Model == "" {
		req.Model = "gpt-4o-mini"
	}
	if !slices.Contains(vk.AllowedModels, req.Model) {
		writeErr(w, http.StatusForbidden, "model_not_allowed", "model not allowed for this virtual key")
		return
	}
	if vk.SpentUSD >= vk.MonthlyBudgetUSD {
		_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
			TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
			Model: req.Model, Action: "BUDGET_EXCEEDED", LatencyMs: msSince(start),
		})
		writeErr(w, http.StatusPaymentRequired, "budget_exceeded", "monthly USD budget exhausted")
		return
	}

	if g.limiter != nil {
		ok, degraded := g.limiter.Allow(r.Context(), vk.ID, vk.RPMLimit, traceID)
		if degraded {
			g.metrics.RateLimitDegradedTotal.Add(1)
			w.Header().Set("X-Aegis-RateLimit-Mode", "degraded-local")
		}
		if !ok {
			_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
				TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
				Model: req.Model, Action: "RATE_LIMITED", LatencyMs: msSince(start),
			})
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "RPM limit exceeded")
			return
		}
	}

	policies, err := g.loadPoliciesCached(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "policy_error", "failed to load policies")
		return
	}

	var rules, snippets []string
	var rawConcat string
	anyRedacted := false
	for i := range req.Messages {
		rawConcat += req.Messages[i].Content + "\n"
		res := security.ScanAndSanitize(req.Messages[i].Content, policies)
		rules = append(rules, res.TriggeredRules...)
		if res.MaskedSnippet != "" {
			snippets = append(snippets, res.MaskedSnippet)
		}
		if res.Blocked {
			g.metrics.BlockedTotal.Add(1)
			g.store.AddRiskScore(r.Context(), vk.ID, 15)
			_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
				TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
				Model: req.Model, Action: "BLOCKED", Rules: dedupe(rules),
				MaskedSnippet: strings.Join(snippets, " | "), RequestSHA256: sha256Hex(rawConcat),
				LatencyMs: msSince(start),
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": map[string]any{"code": "secops_policy_violation", "rules": dedupe(rules), "trace_id": traceID},
			})
			return
		}
		if res.Redacted {
			anyRedacted = true
			g.metrics.RedactedTotal.Add(1)
			req.Messages[i].Content = res.SanitizedText
		}
	}

	var citations, ragSnippets []string
	var ungrounded bool
	if req.UseRAG && g.rag != nil && len(req.Messages) > 0 {
		query := req.Messages[len(req.Messages)-1].Content
		hits, err := g.rag.Search(r.Context(), db.ActorContext{
			TenantID: vk.TenantID, Departments: []string{vk.Department}, Clearance: vk.Clearance,
		}, query, 3)
		if err == nil && len(hits) > 0 {
			for _, h := range hits {
				citations = append(citations, fmt.Sprintf("%s (%s)", h.Title, h.Department))
				ragSnippets = append(ragSnippets, h.Content)
			}
		} else {
			ungrounded = true
		}
	}

	reqHash := sha256Hex(rawConcat)
	if !anyRedacted && !req.UseRAG && !req.Stream {
		if cached, hit := g.store.GetCachedResponse(r.Context(), vk.TenantID, req.Model, rawConcat); hit {
			g.metrics.CacheHitsTotal.Add(1)
			_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
				TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
				Model: req.Model, Action: "CACHE_HIT", RequestSHA256: reqHash, LatencyMs: msSince(start),
			})
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Gateway-Cache", "HIT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}

	pMsgs := make([]providers.Message, 0, len(req.Messages)+1)
	if len(ragSnippets) > 0 {
		pMsgs = append(pMsgs, providers.Message{
			Role:    "system",
			Content: "Grounding context:\n" + strings.Join(ragSnippets, "\n---\n"),
		})
	}
	for _, m := range req.Messages {
		pMsgs = append(pMsgs, providers.Message{Role: m.Role, Content: m.Content})
	}
	pReq := providers.ChatRequest{Model: req.Model, Messages: pMsgs, Stream: req.Stream}
	pol := providers.ResidencyPolicy{AllowedRegions: req.AllowedRegions, RequireZDR: req.RequireZDR}

	if req.Stream {
		g.handleStreamChat(w, r, start, traceID, vk, req, pReq, pol, policies, reqHash)
		return
	}

	upResp, usedFallback, err := g.router.ExecuteChat(r.Context(), pReq, pol)
	if err != nil {
		status := http.StatusServiceUnavailable
		code := "upstream_unavailable"
		if errors.Is(err, providers.ErrResidencyViolation) {
			status = http.StatusForbidden
			code = "residency_policy_violation"
		}
		writeErr(w, status, code, err.Error())
		return
	}

	outScan := security.ScanAndSanitize(upResp.Content, policies)
	content := outScan.SanitizedText
	if outScan.Blocked {
		g.metrics.OutputDLPBlockedTotal.Add(1)
		_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
			TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
			Model: req.Model, Action: "OUTPUT_DLP_BLOCKED", Rules: outScan.TriggeredRules,
			MaskedSnippet: outScan.MaskedSnippet, RequestSHA256: reqHash, LatencyMs: msSince(start),
		})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": map[string]any{"code": "output_dlp_violation", "rules": outScan.TriggeredRules, "trace_id": traceID},
		})
		return
	}

	cost := float64(upResp.Usage.PromptTokens)*0.00000015 + float64(upResp.Usage.CompletionTokens)*0.0000006
	_ = g.store.ChargeBudget(r.Context(), vk.ID, cost)

	respObj := map[string]any{
		"id":                 "chatcmpl-" + uuid.NewString()[:8],
		"object":             "chat.completion",
		"model":              req.Model,
		"provider":           upResp.Provider,
		"region":             upResp.Region,
		"citations":          citations,
		"ungrounded_warning": ungrounded,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]string{"role": "assistant", "content": content},
			"finish_reason": "stop",
		}},
		"usage": upResp.Usage,
	}
	respBytes, _ := json.Marshal(respObj)
	if !anyRedacted && !req.UseRAG {
		g.store.PutCachedResponse(r.Context(), vk.TenantID, req.Model, rawConcat, respBytes)
	}

	action := "ALLOWED"
	if anyRedacted {
		action = "REDACTED"
	} else if usedFallback {
		action = "FALLBACK_USED"
	}
	_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
		Model: req.Model, Action: action, Rules: dedupe(rules), Citations: citations,
		UngroundedWarning: ungrounded, MaskedSnippet: strings.Join(snippets, " | "),
		RequestSHA256: reqHash, PromptTokens: upResp.Usage.PromptTokens,
		OutputTokens: upResp.Usage.CompletionTokens, CostUSD: cost, LatencyMs: msSince(start),
	})

	w.Header().Set("X-Gateway-Provider", upResp.Provider)
	w.Header().Set("X-Gateway-Region", upResp.Region)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000.0 }
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}
