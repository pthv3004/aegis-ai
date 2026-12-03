package rag

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"aegis-ai/internal/db"
	"aegis-ai/internal/security"
)

const VectorDim = 384

type ChunkHit struct {
	DocumentID string  `json:"document_id"`
	Title      string  `json:"title"`
	Department string  `json:"department"`
	Clearance  int     `json:"clearance"`
	Content    string  `json:"content"`
	RRFScore   float64 `json:"rrf_score"`
}

type Service struct {
	pool     *pgxpool.Pool
	embedder Embedder
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, embedder: LocalHashEmbedder{}}
}

func (s *Service) SetEmbedder(e Embedder) {
	if e != nil {
		s.embedder = e
	}
}

func (s *Service) IngestDocument(ctx context.Context, ac db.ActorContext, title, dept string, clearance int, content string) (string, error) {
	if dept == "" {
		dept = "general"
	}
	if clearance < 1 || clearance > 3 {
		clearance = 1
	}
	chunks := ChunkText(content, 800, 120)
	if len(chunks) == 0 {
		chunks = []string{content}
	}
	vecs := make([]string, len(chunks))
	for i, ch := range chunks {
		vec, err := s.embedder.Embed(ctx, ch)
		if err != nil {
			return "", err
		}
		vecs[i] = FormatVector(vec)
	}
	docID := uuid.NewString()

	err := db.WithActorTx(ctx, s.pool, ac, 5000, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO documents (id, tenant_id, title, department, clearance)
			VALUES ($1, $2, $3, $4, $5)
		`, docID, ac.TenantID, title, dept, clearance); err != nil {
			return err
		}
		for i, ch := range chunks {
			if _, err := tx.Exec(ctx, `
				INSERT INTO document_chunks (document_id, tenant_id, department, clearance, chunk_index, content, embedding)
				VALUES ($1, $2, $3, $4, $5, $6, $7::vector)
			`, docID, ac.TenantID, dept, clearance, i, ch, vecs[i]); err != nil {
				return err
			}
		}
		return nil
	})
	return docID, err
}

// Search executes Permission-Aware Hybrid Search (BM25 + pgvector HNSW iterative_scan + RRF)
// strictly scoped by the caller's ActorContext via PostgreSQL FORCE ROW LEVEL SECURITY,
// and filters out chunks containing Indirect Prompt Injection payloads.
func (s *Service) Search(ctx context.Context, ac db.ActorContext, query string, topK int) ([]ChunkHit, error) {
	if topK <= 0 || topK > 20 {
		topK = 5
	}
	qVec, err := s.embedder.Embed(ctx, query)
	if err != nil {
		return nil, err
	}
	vecLit := FormatVector(qVec)
	injPol := map[string]security.PolicyRule{"injection_override": {Action: "BLOCK", Enabled: true}}

	var hits []ChunkHit
	err = db.WithActorTx(ctx, s.pool, ac, 2000, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL hnsw.iterative_scan = strict_order`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			WITH bm25_cands AS (
				SELECT id, ROW_NUMBER() OVER (ORDER BY paradedb.score(id) DESC) AS r
				FROM document_chunks
				WHERE content @@@ $1
				ORDER BY paradedb.score(id) DESC
				LIMIT $3
			),
			vec_cands AS (
				SELECT id, ROW_NUMBER() OVER (ORDER BY embedding <=> $2::vector ASC) AS r
				FROM document_chunks
				ORDER BY embedding <=> $2::vector ASC
				LIMIT $3
			),
			fused AS (
				SELECT COALESCE(b.id, v.id) AS id,
				       (COALESCE(1.0/(60.0 + b.r), 0.0) + COALESCE(1.0/(60.0 + v.r), 0.0)) AS score
				FROM bm25_cands b
				FULL OUTER JOIN vec_cands v ON b.id = v.id
			)
			SELECT c.document_id::text, d.title, c.department, c.clearance, c.content, f.score
			FROM fused f
			JOIN document_chunks c ON c.id = f.id
			JOIN documents d ON d.id = c.document_id
			ORDER BY f.score DESC
			LIMIT $4
		`, query, vecLit, topK*4, topK*2)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h ChunkHit
			if err := rows.Scan(&h.DocumentID, &h.Title, &h.Department, &h.Clearance, &h.Content, &h.RRFScore); err != nil {
				return err
			}
			// Phase 3 Indirect Prompt Injection Guard: drop poisoned chunks
			if scan := security.ScanAndSanitize(h.Content, injPol); scan.Blocked {
				continue
			}
			hits = append(hits, h)
			if len(hits) >= topK {
				break
			}
		}
		return rows.Err()
	})
	return hits, err
}

func EmbedText(text string) []float32 {
	vec := make([]float32, VectorDim)
	for _, tok := range strings.Fields(strings.ToLower(text)) {
		clean := strings.Trim(tok, ".,!?;:\"'()[]{}")
		if clean == "" {
			continue
		}
		addFeat(vec, "w:"+clean, 2.0)
		for i := 0; i+3 <= len(clean); i++ {
			addFeat(vec, "g:"+clean[i:i+3], 0.6)
		}
	}
	var sq float64
	for _, v := range vec {
		sq += float64(v) * float64(v)
	}
	if sq == 0 {
		vec[0] = 1.0
		return vec
	}
	inv := float32(1.0 / math.Sqrt(sq))
	for i := range vec {
		vec[i] *= inv
	}
	return vec
}

func addFeat(vec []float32, feat string, weight float32) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	sum := h.Sum64()
	idx := int(sum % VectorDim)
	if (sum>>63)&1 == 1 {
		vec[idx] -= weight
	} else {
		vec[idx] += weight
	}
}

func FormatVector(vec []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, v := range vec {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(v), 'f', 6, 32))
	}
	b.WriteByte(']')
	return fmt.Sprint(b.String())
}
