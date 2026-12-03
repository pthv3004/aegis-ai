package rag

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

type LocalHashEmbedder struct{}

func (LocalHashEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	return EmbedText(text), nil
}

// HTTPEmbedder supports OpenAI-compatible (/v1/embeddings) and Ollama (/api/embeddings) neural models.
type HTTPEmbedder struct {
	baseURL string
	apiKey  string
	model   string
	client  *http.Client
}

func NewHTTPEmbedder(baseURL, apiKey, model string) *HTTPEmbedder {
	return &HTTPEmbedder{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		model:   model,
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (e *HTTPEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	payload, _ := json.Marshal(map[string]any{
		"model":      e.model,
		"input":      text,
		"dimensions": VectorDim,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.baseURL+"/embeddings", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("embedder status %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
		Embedding []float32 `json:"embedding"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	var vec []float32
	if len(parsed.Data) > 0 {
		vec = parsed.Data[0].Embedding
	} else {
		vec = parsed.Embedding
	}
	if len(vec) == 0 {
		return nil, fmt.Errorf("empty embedding vector returned")
	}
	return fitAndNormalize(vec, VectorDim), nil
}

func fitAndNormalize(in []float32, dim int) []float32 {
	out := make([]float32, dim)
	n := len(in)
	if n > dim {
		n = dim
	}
	copy(out, in[:n])
	var sum float64
	for _, v := range out {
		sum += float64(v * v)
	}
	if norm := float32(math.Sqrt(sum)); norm > 0 {
		for i := range out {
			out[i] /= norm
		}
	}
	return out
}
