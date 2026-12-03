# AegisAI — Enterprise User & Operator Guide

## 1. End-User AI Workspace (`/workspace` on `:3000`)
Employees access AegisAI without needing raw OpenAI/Anthropic vendor keys:
1. Open `http://localhost:3000` and select **End-User Workspace**.
2. Paste your assigned Virtual Key (`agw_live_...`) and click **Connect Key** to inspect your Department, Clearance Level (`L1–L3`), Monthly USD Budget, RPM Limit, and Risk Score.
3. Use **DLP Inspect Only** (`POST /v1/inspect`) to pre-check sensitive text before sending, or **Send to AI Gateway** (`POST /v1/chat/completions`) with optional **Permission-Aware RAG**.
4. If your key is auto-quarantined due to a false positive, submit an **Appeal** (`POST /workspace/api/appeals`) with business justification for SecOps review.

## 2. Admin Console — 4 RBAC Personas
| Persona | Email | Dev Login Token | Capabilities |
| :--- | :--- | :--- | :--- |
| Super Admin | `super@aegis.local` | `aegis-super-dev` | Full platform access |
| SecOps Manager | `secops@aegis.local` | `aegis-secops-admin-dev` | DLP rules, HITL approvals (SoD), Bulk CSV, Kill-Switch, Appeals |
| Dept Manager | `sales.mgr@aegis.local` | `aegis-sales-mgr-dev` | Department Virtual Keys & FinOps Chargeback CSV |
| Compliance Auditor | `auditor@aegis.local` | `aegis-auditor-dev` | Read-only WORM audit logs, Export JSON, Break-Glass Unmask |

## 3. OpenAI-Compatible SDK Integration
Point any OpenAI-compatible client (Python, Node, Cursor, LangChain) to `http://localhost:8090/v1` with `Authorization: Bearer agw_...`.
