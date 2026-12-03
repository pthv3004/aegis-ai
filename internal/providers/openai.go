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

// OpenAICompatAdapter supports OpenAI, Azure/vLLM OpenAI-compatible endpoints, and Ollama /v1.
type OpenAICompatAdapter struct {
	name    string
	baseURL string
	apiKey  string
	region  string
	zdr     bool
	enabled bool
	client  *http.Client
}

func NewOpenAIAdapter(baseURL, apiKey, region string, zdr bool) *OpenAICompatAdapter {
	return &OpenAICompatAdapter{
		name:    "openai",
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		region:  region,
		zdr:     zdr,
		enabled: apiKey != "",
		client:  &http.Client{Timeout: 45 * time.Second},
	}
}

func NewOllamaAdapter(baseURL string) *OpenAICompatAdapter {
	return &OpenAICompatAdapter{
		name:    "ollama-local",
		baseURL: strings.TrimRight(baseURL, "/"),
		region:  "LOCAL",
		zdr:     true,
		enabled: baseURL != "",
		client:  &http.Client{Timeout: 60 * time.Second},
	}
}

func (a *OpenAICompatAdapter) Name() string            { return a.name }
func (a *OpenAICompatAdapter) Region() string          { return a.region }
func (a *OpenAICompatAdapter) ZeroDataRetention() bool { return a.zdr }
func (a *OpenAICompatAdapter) Enabled() bool           { return a.enabled }

func (a *OpenAICompatAdapter) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	req.Stream = false
	body, _ := json.Marshal(req)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.apiKey)
	}
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%s status %d: %s", a.name, resp.StatusCode, string(raw))
	}
	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage Usage `json:"usage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	content := ""
	if len(parsed.Choices) > 0 {
		content = parsed.Choices[0].Message.Content
	}
	return &ChatResponse{
		Provider: a.name,
		Region:   a.region,
		Model:    parsed.Model,
		Content:  content,
		Usage:    parsed.Usage,
	}, nil
}

func (a *OpenAICompatAdapter) ChatStream(ctx context.Context, req ChatRequest, onDelta func(string) error) (Usage, error) {
	req.Stream = true
	body, _ := json.Marshal(req)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Usage{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.apiKey)
	}
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return Usage{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return Usage{}, fmt.Errorf("%s stream status %d: %s", a.name, resp.StatusCode, string(raw))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var usage Usage
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *Usage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue
		}
		if chunk.Usage != nil {
			usage = *chunk.Usage
		}
		if len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content != "" {
			if err := onDelta(chunk.Choices[0].Delta.Content); err != nil {
				return usage, err
			}
		}
	}
	return usage, scanner.Err()
}
