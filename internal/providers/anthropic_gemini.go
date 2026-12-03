package providers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type AnthropicAdapter struct {
	baseURL string
	apiKey  string
	region  string
	zdr     bool
	client  *http.Client
}

func NewAnthropicAdapter(baseURL, apiKey, region string, zdr bool) *AnthropicAdapter {
	return &AnthropicAdapter{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		region:  region,
		zdr:     zdr,
		client:  &http.Client{Timeout: 45 * time.Second},
	}
}

func (a *AnthropicAdapter) Name() string            { return "anthropic" }
func (a *AnthropicAdapter) Region() string          { return a.region }
func (a *AnthropicAdapter) ZeroDataRetention() bool { return a.zdr }
func (a *AnthropicAdapter) Enabled() bool           { return a.apiKey != "" }

func (a *AnthropicAdapter) buildPayload(req ChatRequest, stream bool) []byte {
	var sysParts []string
	var msgs []map[string]string
	for _, m := range req.Messages {
		if m.Role == "system" {
			sysParts = append(sysParts, m.Content)
			continue
		}
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	payload := map[string]any{
		"model":      req.Model,
		"max_tokens": 1024,
		"messages":   msgs,
		"stream":     stream,
	}
	if len(sysParts) > 0 {
		payload["system"] = strings.Join(sysParts, "\n")
	}
	b, _ := json.Marshal(payload)
	return b
}

func (a *AnthropicAdapter) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/v1/messages", bytes.NewReader(a.buildPayload(req, false)))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", a.apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("anthropic status %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Model   string `json:"model"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	text := ""
	if len(parsed.Content) > 0 {
		text = parsed.Content[0].Text
	}
	return &ChatResponse{
		Provider: "anthropic",
		Region:   a.region,
		Model:    parsed.Model,
		Content:  text,
		Usage: Usage{
			PromptTokens:     parsed.Usage.InputTokens,
			CompletionTokens: parsed.Usage.OutputTokens,
			TotalTokens:      parsed.Usage.InputTokens + parsed.Usage.OutputTokens,
		},
	}, nil
}

func (a *AnthropicAdapter) ChatStream(ctx context.Context, req ChatRequest, onDelta func(string) error) (Usage, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/v1/messages", bytes.NewReader(a.buildPayload(req, true)))
	if err != nil {
		return Usage{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", a.apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return Usage{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return Usage{}, fmt.Errorf("anthropic stream status %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev struct {
			Type  string `json:"type"`
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
			if ev.Type == "content_block_delta" && ev.Delta.Text != "" {
				if err := onDelta(ev.Delta.Text); err != nil {
					return Usage{}, err
				}
			}
		}
	}
	return Usage{}, scanner.Err()
}

type GeminiAdapter struct {
	baseURL string
	apiKey  string
	region  string
	zdr     bool
	client  *http.Client
}

func NewGeminiAdapter(baseURL, apiKey, region string, zdr bool) *GeminiAdapter {
	return &GeminiAdapter{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		region:  region,
		zdr:     zdr,
		client:  &http.Client{Timeout: 45 * time.Second},
	}
}

func (g *GeminiAdapter) Name() string            { return "gemini" }
func (g *GeminiAdapter) Region() string          { return g.region }
func (g *GeminiAdapter) ZeroDataRetention() bool { return g.zdr }
func (g *GeminiAdapter) Enabled() bool           { return g.apiKey != "" }

func (g *GeminiAdapter) buildPayload(req ChatRequest) []byte {
	var contents []map[string]any
	for _, m := range req.Messages {
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	b, _ := json.Marshal(map[string]any{"contents": contents})
	return b
}

func (g *GeminiAdapter) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	url := fmt.Sprintf("%s/v1beta/models/%s:generateContent", g.baseURL, req.Model)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(g.buildPayload(req)))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", g.apiKey)
	resp, err := g.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("gemini status %d", resp.StatusCode)
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	text := ""
	if len(parsed.Candidates) > 0 && len(parsed.Candidates[0].Content.Parts) > 0 {
		text = parsed.Candidates[0].Content.Parts[0].Text
	}
	return &ChatResponse{Provider: "gemini", Region: g.region, Model: req.Model, Content: text}, nil
}

func (g *GeminiAdapter) ChatStream(ctx context.Context, req ChatRequest, onDelta func(string) error) (Usage, error) {
	url := fmt.Sprintf("%s/v1beta/models/%s:streamGenerateContent?alt=sse", g.baseURL, req.Model)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(g.buildPayload(req)))
	if err != nil {
		return Usage{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", g.apiKey)
	resp, err := g.client.Do(httpReq)
	if err != nil {
		return Usage{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return Usage{}, fmt.Errorf("gemini stream status %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var chunk struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &chunk) == nil {
			if len(chunk.Candidates) > 0 && len(chunk.Candidates[0].Content.Parts) > 0 {
				t := chunk.Candidates[0].Content.Parts[0].Text
				if t != "" {
					if err := onDelta(t); err != nil {
						return Usage{}, err
					}
				}
			}
		}
	}
	return Usage{}, scanner.Err()
}
