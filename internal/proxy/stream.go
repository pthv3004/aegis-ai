package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/providers"
	"aegis-ai/internal/security"
	"aegis-ai/internal/store"
)

func (g *Gateway) handleStreamChat(
	w http.ResponseWriter,
	r *http.Request,
	start time.Time,
	traceID string,
	vk store.VirtualKey,
	req ChatRequest,
	pReq providers.ChatRequest,
	pol providers.ResidencyPolicy,
	policies map[string]security.PolicyRule,
	reqHash string,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	inspector := security.NewStreamInspector(policies)
	var aborted bool
	var triggered []string

	emitSSE := func(text string) {
		if text == "" {
			return
		}
		payload, _ := json.Marshal(map[string]any{
			"id":      "chatcmpl-" + traceID[:8],
			"object":  "chat.completion.chunk",
			"model":   req.Model,
			"choices": []map[string]any{{"index": 0, "delta": map[string]string{"content": text}}},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
	}

	adapter, usage, usedFallback, err := g.router.ExecuteStream(r.Context(), pReq, pol, func(delta string) error {
		emit, abort, rules := inspector.Feed(delta)
		emitSSE(emit)
		if abort {
			aborted = true
			triggered = append(triggered, rules...)
			return fmt.Errorf("output_dlp_aborted")
		}
		return nil
	})

	if !aborted && err == nil {
		emit, abort, rules := inspector.Flush()
		emitSSE(emit)
		if abort {
			aborted = true
			triggered = append(triggered, rules...)
		}
	}

	if aborted {
		g.metrics.OutputDLPBlockedTotal.Add(1)
		_, _ = fmt.Fprintf(w, "data: [TERMINATED_DLP]\n\n")
		flusher.Flush()
		_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
			TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
			Model: req.Model, Action: "OUTPUT_DLP_BLOCKED", Rules: dedupe(triggered),
			MaskedSnippet: "stream terminated by SSE holdback DLP", RequestSHA256: reqHash,
			LatencyMs: msSince(start),
		})
		return
	}

	if err != nil {
		_, _ = fmt.Fprintf(w, "data: {\"error\":%q}\n\n", err.Error())
		flusher.Flush()
		return
	}

	_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
	flusher.Flush()

	cost := float64(usage.PromptTokens)*0.00000015 + float64(usage.CompletionTokens)*0.0000006
	_ = g.store.ChargeBudget(r.Context(), vk.ID, cost)
	action := "ALLOWED"
	if usedFallback {
		action = "FALLBACK_USED"
	}
	provName := ""
	if adapter != nil {
		provName = adapter.Name()
	}
	_ = audit.Append(r.Context(), g.store.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
		Model: req.Model + ":" + strings.TrimSpace(provName), Action: action,
		RequestSHA256: reqHash, PromptTokens: usage.PromptTokens, OutputTokens: usage.CompletionTokens,
		CostUSD: cost, LatencyMs: msSince(start),
	})
}
