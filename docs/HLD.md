# High-Level Design (HLD) — AegisAI v2.1 (Market-Benchmarked)

## 1. Kiến trúc 4 Mặt phẳng & Bài học từ Kong / LiteLLM / Portkey

```
[End-User / IDE / App / Envoy Sidecar]
       │ (HTTP/JSON + SSE / BaseURL / POST /v1/inspect)
       ▼
┌──────────────────────────────────────────────────────────────────────────┐
│ 1. DATA PLANE: cmd/gateway (:8090)                                       │
│    L1 In-Memory Key/Policy Cache (<0.05ms, invalidated via Redis PubSub) │
│    → Redis RL (Local Token Bucket Fallback)                              │
│    → Guardrail Hook Chain: PreHook (NFKC/Base64/Luhn/Injection)          │
│    → Permission-Aware RAG (FORCE RLS) + Indirect RAG Injection Guard     │
│    → ProviderAdapter Registry (Residency + ZDR + Circuit Breaker)        │
│    → PostHook (SSE Holdback Scanner) → Sync BLOCKED / Buffered Audit     │
└──────────────┬───────────────────────────────────────┬───────────────────┘
               │ Temporal gRPC                         │ 3 Logical DB Pools
               ▼                                       ▼
┌───────────────────────────┐             ┌────────────────────────────────┐
│ 2. DURABLE PLANE          │             │ 3. DATA & WORM AUDIT PLANE     │
│    cmd/worker (Temporal)  │             │    CORE_DB_URL (Keys, Policies,│
│    72h HITL Approvals     │             │      Providers, Prompts)       │
│    SIEM & Alert Webhooks  │             │    RAG_DB_URL  (pgvector+BM25) │
│    Retention TTL Cleaner  │             │    AUDIT_DB_URL (WORM + HMAC)  │
└──────────────▲────────────┘             └──────────▲─────────────────────┘
               │ Temporal gRPC                       │
┌──────────────┴─────────────────────────────────────┴─────────────────────┐
│ 4. CONTROL PLANE & UI: cmd/control (:8091) + web/ (:3000)                │
│    Admin JWT RBAC (4 Roles) · SCIM 2.0 · Break-Glass Unmask              │
│    Redis Pub/Sub Cache Invalidation · Chargeback CSV · /workspace/api/*  │
└──────────────────────────────────────────────────────────────────────────┘
```

## 2. Cấu trúc Thư mục Đích (Target Structure)
```text
aegis-ai/
├── cmd/
│   ├── gateway/main.go        # Data Plane (:8090) — Proxy, DLP, RAG, Tool Gate, Metrics
│   ├── control/main.go        # Control Plane (:8091) — Admin RBAC, SCIM, Workspace API
│   └── worker/main.go         # Durable Plane — Temporal HITL + SIEM/Alert Dispatcher
├── internal/
│   ├── audit/                 # WORM Hash Chain (HMAC-SHA256 + hmac_key_id) + Batch Writer
│   ├── cache/                 # L1 In-Memory Key/Policy Cache + Redis Pub/Sub Invalidation
│   ├── config/                # 3 Logical DB URLs + HMAC Keys + Provider Env
│   ├── db/                    # pgxpool + WithActorTx (FORCE RLS)
│   ├── providers/             # ProviderAdapter Interface (OpenAI, Gemini, Ollama, Sim) + Residency CB
│   ├── proxy/                 # Guardrail Hook Chain + /v1/chat/completions (JSON/SSE) + /v1/inspect
│   ├── rag/                   # Hybrid Search (pgvector iterative_scan + BM25 + RRF)
│   ├── ratelimit/             # Redis Lua Sliding Window + In-Memory Degraded Token Bucket
│   ├── security/              # NFKC/Base64/URL Normalizer, DLP/Luhn, Injection, SSE Holdback
│   ├── store/                 # Keys, Tenants, Policies, Prompts, Appeals, SCIM, Chargeback
│   ├── tools/                 # Tool Firewall + Temporal 72h Workflow & Activities
│   └── admin/                 # Admin JWT RBAC (4 roles), SCIM 2.0, Break-Glass, Workspace API
├── web/                       # React + TypeScript + Vite + Tailwind (7 Screens)
├── migrations/                # 001..003 SQL
└── docs/                      # PRD.md, HLD.md, PLAN.md, SPEC.md, 5 Archify Dataflows
```

## 3. Ma trận Giao thức & Degraded Mode
* **Hot-Path Auth/Policy:** L1 In-Memory Cache (`10s` TTL) + **Redis Pub/Sub** đẩy sự kiện `key_revoked` / `policy_updated` / `dept_frozen` tức thì tới mọi `gateway` replica.
* **Service-to-Service (`gateway`/`control` ↔ `worker`):** **Temporal gRPC + Protobuf**.
* **Degraded Mode:** Redis chết → Local Token Bucket (`X-RateLimit-Mode: degraded-local`); Temporal chết → Chat/RAG chạy 100%, chỉ Tool `DESTRUCTIVE_HIGH` trả `503`; Primary LLM lỗi → Failover đúng `allowed_regions` & `require_zdr`.
