package providers

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

var (
	ErrResidencyViolation  = errors.New("no provider satisfies residency/ZDR policy")
	ErrUpstreamUnavailable = errors.New("all eligible upstream providers failed or circuit open")
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ChatRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Stream   bool      `json:"stream,omitempty"`
}

type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type ChatResponse struct {
	Provider string `json:"provider"`
	Region   string `json:"region"`
	Model    string `json:"model"`
	Content  string `json:"content"`
	Usage    Usage  `json:"usage"`
}

type ProviderAdapter interface {
	Name() string
	Region() string
	ZeroDataRetention() bool
	Enabled() bool
	Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error)
	ChatStream(ctx context.Context, req ChatRequest, onDelta func(string) error) (Usage, error)
}

type ResidencyPolicy struct {
	AllowedRegions []string
	RequireZDR     bool
}

type CircuitBreaker struct {
	mu        sync.Mutex
	failures  int
	openUntil time.Time
	ForceFail bool
}

func (cb *CircuitBreaker) Allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.ForceFail {
		return false
	}
	return !(cb.failures >= 3 && time.Now().Before(cb.openUntil))
}

func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
}

func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures++
	if cb.failures >= 3 {
		cb.openUntil = time.Now().Add(15 * time.Second)
	}
}

func (cb *CircuitBreaker) State() string {
	if !cb.Allow() {
		return "OPEN"
	}
	return "CLOSED"
}

type Router struct {
	adapters []ProviderAdapter
	breakers map[string]*CircuitBreaker
}

func NewRouter(adapters ...ProviderAdapter) *Router {
	br := make(map[string]*CircuitBreaker, len(adapters))
	for _, a := range adapters {
		br[a.Name()] = &CircuitBreaker{}
	}
	return &Router{adapters: adapters, breakers: br}
}

func (r *Router) Breaker(name string) *CircuitBreaker {
	return r.breakers[name]
}

func (r *Router) PrimaryBreaker() *CircuitBreaker {
	if len(r.adapters) == 0 {
		return &CircuitBreaker{}
	}
	return r.breakers[r.adapters[0].Name()]
}

func (r *Router) Eligible(pol ResidencyPolicy) []ProviderAdapter {
	var out []ProviderAdapter
	for _, a := range r.adapters {
		if !a.Enabled() {
			continue
		}
		if pol.RequireZDR && !a.ZeroDataRetention() {
			continue
		}
		if len(pol.AllowedRegions) > 0 && !slices.Contains(pol.AllowedRegions, a.Region()) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (r *Router) ExecuteChat(ctx context.Context, req ChatRequest, pol ResidencyPolicy) (*ChatResponse, bool, error) {
	eligible := r.Eligible(pol)
	if len(eligible) == 0 {
		return nil, false, ErrResidencyViolation
	}
	for idx, a := range eligible {
		cb := r.breakers[a.Name()]
		if cb != nil && !cb.Allow() {
			continue
		}
		resp, err := a.Chat(ctx, req)
		if err == nil {
			if cb != nil {
				cb.RecordSuccess()
			}
			return resp, idx > 0, nil
		}
		if cb != nil {
			cb.RecordFailure()
		}
	}
	return nil, false, ErrUpstreamUnavailable
}

func (r *Router) ExecuteStream(ctx context.Context, req ChatRequest, pol ResidencyPolicy, onDelta func(string) error) (ProviderAdapter, Usage, bool, error) {
	eligible := r.Eligible(pol)
	if len(eligible) == 0 {
		return nil, Usage{}, false, ErrResidencyViolation
	}
	for idx, a := range eligible {
		cb := r.breakers[a.Name()]
		if cb != nil && !cb.Allow() {
			continue
		}
		usage, err := a.ChatStream(ctx, req, onDelta)
		if err == nil {
			if cb != nil {
				cb.RecordSuccess()
			}
			return a, usage, idx > 0, nil
		}
		if cb != nil {
			cb.RecordFailure()
		}
	}
	return nil, Usage{}, false, ErrUpstreamUnavailable
}
