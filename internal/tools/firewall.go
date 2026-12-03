package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"aegis-ai/internal/audit"
	"aegis-ai/internal/security"
	"aegis-ai/internal/store"
)

const SignalToolDecision = "tool-decision"

type ToolDecisionSignal struct {
	Approved bool   `json:"approved"`
	Reviewer string `json:"reviewer"`
	Note     string `json:"note"`
}

type ToolWorkflowInput struct {
	WorkflowID      string        `json:"workflow_id"`
	TraceID         string        `json:"trace_id"`
	TenantID        string        `json:"tenant_id"`
	KeyPrefix       string        `json:"key_prefix"`
	KeyName         string        `json:"key_name"`
	ToolName        string        `json:"tool_name"`
	RiskLevel       string        `json:"risk_level"`
	ApprovalTimeout time.Duration `json:"approval_timeout"`
}

type Activities struct {
	store *store.Store
}

func NewActivities(st *store.Store) *Activities { return &Activities{store: st} }

func (a *Activities) RecordToolOutcome(ctx context.Context, in ToolWorkflowInput, status, reviewer, note string) error {
	if err := a.store.UpdateToolApproval(ctx, in.WorkflowID, status, reviewer, note); err != nil {
		return err
	}
	return audit.Append(ctx, a.store.Pool(), audit.DefaultKeyring(), audit.Entry{
		TraceID:       in.TraceID,
		TenantID:      in.TenantID,
		KeyPrefix:     in.KeyPrefix,
		KeyName:       in.KeyName,
		Model:         "tool:" + in.ToolName,
		Action:        "TOOL_" + status,
		MaskedSnippet: fmt.Sprintf("tool=%s risk=%s reviewer=%s note=%s", in.ToolName, in.RiskLevel, reviewer, note),
		RequestSHA256: store.HashKey(in.WorkflowID),
	})
}

func ToolApprovalWorkflow(ctx workflow.Context, in ToolWorkflowInput) (string, error) {
	ao := workflow.ActivityOptions{
		StartToCloseTimeout: 15 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	}
	actCtx := workflow.WithActivityOptions(ctx, ao)
	var act *Activities

	timeout := in.ApprovalTimeout
	if timeout <= 0 {
		timeout = 72 * time.Hour
	}

	var sig ToolDecisionSignal
	timedOut := false
	sel := workflow.NewSelector(ctx)
	sigCh := workflow.GetSignalChannel(ctx, SignalToolDecision)
	timerF := workflow.NewTimer(ctx, timeout)

	sel.AddReceive(sigCh, func(c workflow.ReceiveChannel, _ bool) { c.Receive(ctx, &sig) })
	sel.AddFuture(timerF, func(f workflow.Future) { timedOut = true })
	sel.Select(ctx)

	if timedOut {
		_ = workflow.ExecuteActivity(actCtx, act.RecordToolOutcome, in, "TIMED_OUT", "system", "72h approval timeout").Get(ctx, nil)
		return "TIMED_OUT", nil
	}
	if !sig.Approved {
		_ = workflow.ExecuteActivity(actCtx, act.RecordToolOutcome, in, "REJECTED", sig.Reviewer, sig.Note).Get(ctx, nil)
		return "REJECTED", nil
	}
	_ = workflow.ExecuteActivity(actCtx, act.RecordToolOutcome, in, "EXECUTED", sig.Reviewer, sig.Note).Get(ctx, nil)
	return "EXECUTED", nil
}

type Firewall struct {
	store     *store.Store
	temporal  client.Client
	taskQueue string
}

func NewFirewall(st *store.Store, tc client.Client, taskQueue string) *Firewall {
	return &Firewall{store: st, temporal: tc, taskQueue: taskQueue}
}

func (f *Firewall) HandleExecuteTool(w http.ResponseWriter, r *http.Request) {
	traceID := uuid.NewString()
	rawKey := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	vk, err := f.store.AuthenticateKey(r.Context(), rawKey)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}

	var req struct {
		ToolName  string         `json:"tool_name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	tp, err := f.store.GetToolPolicy(r.Context(), req.ToolName)
	if err != nil || !tp.Enabled {
		f.store.AddRiskScore(r.Context(), vk.ID, 20)
		_ = audit.Append(r.Context(), f.store.Pool(), audit.DefaultKeyring(), audit.Entry{
			TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
			Model: "tool:" + req.ToolName, Action: "TOOL_DENIED", MaskedSnippet: "unregistered or disabled tool",
			RequestSHA256: store.HashKey(req.ToolName),
		})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tool not registered or disabled", "trace_id": traceID})
		return
	}

	// Mask any PII inside tool arguments before saving to approval queue / audit
	policies, _ := f.store.LoadPolicies(r.Context())
	argBytes, _ := json.Marshal(req.Arguments)
	scan := security.ScanAndSanitize(string(argBytes), policies)
	maskedJSON, _ := json.Marshal(map[string]string{"masked": scan.MaskedSnippet})

	if tp.RiskLevel == "READ_LOW" {
		_ = audit.Append(r.Context(), f.store.Pool(), audit.DefaultKeyring(), audit.Entry{
			TraceID: traceID, TenantID: vk.TenantID, KeyPrefix: vk.KeyPrefix, KeyName: vk.Name,
			Model: "tool:" + req.ToolName, Action: "TOOL_EXECUTED", MaskedSnippet: scan.MaskedSnippet,
			RequestSHA256: store.HashKey(string(argBytes)),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "EXECUTED",
			"risk_level": tp.RiskLevel,
			"trace_id":   traceID,
		})
		return
	}

	// WRITE_MEDIUM / DESTRUCTIVE_HIGH -> Suspend & start Temporal Human-in-the-Loop Workflow!
	wfID := "tool-approve-" + uuid.NewString()[:8]
	if err := f.store.CreateToolApproval(r.Context(), store.ToolApproval{
		WorkflowID: wfID, TraceID: traceID, TenantID: vk.TenantID,
		ActorKeyPrefix: vk.KeyPrefix, ActorName: vk.Name, ToolName: req.ToolName,
		RiskLevel: tp.RiskLevel, ArgumentsMasked: maskedJSON, Status: "PENDING",
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if f.temporal != nil {
		_, err = f.temporal.ExecuteWorkflow(r.Context(), client.StartWorkflowOptions{
			ID:        wfID,
			TaskQueue: f.taskQueue,
		}, ToolApprovalWorkflow, ToolWorkflowInput{
			WorkflowID: wfID, TraceID: traceID, TenantID: vk.TenantID,
			KeyPrefix: vk.KeyPrefix, KeyName: vk.Name, ToolName: req.ToolName,
			RiskLevel: tp.RiskLevel, ApprovalTimeout: 72 * time.Hour,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":      "PENDING_APPROVAL",
		"workflow_id": wfID,
		"risk_level":  tp.RiskLevel,
		"trace_id":    traceID,
	})
}

func (f *Firewall) Decide(ctx context.Context, wfID string, sig ToolDecisionSignal) error {
	if f.temporal == nil {
		return fmt.Errorf("temporal client not configured")
	}
	return f.temporal.SignalWorkflow(ctx, wfID, "", SignalToolDecision, sig)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
