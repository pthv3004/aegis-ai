import React, { useEffect, useState } from 'react';
import { Shield, Activity, Lock, FileCheck, Key, Database, Terminal } from 'lucide-react';
import { apiFetch } from './api';
import { WorkspacePortal } from './components/WorkspacePortal';
import { PoliciesTab, ApprovalsTab, AuditTab, IAMFinOpsTab, RAGSimulatorTab } from './components/AdminSections';

type Tab = 'workspace' | 'overview' | 'policies' | 'approvals' | 'audit' | 'iam' | 'rag';

const PERSONAS = [
  { label: 'Super Admin', email: 'super@aegis.local', token: 'aegis-super-dev' },
  { label: 'SecOps Manager', email: 'secops@aegis.local', token: 'aegis-secops-admin-dev' },
  { label: 'Sales Dept Mgr', email: 'sales.mgr@aegis.local', token: 'aegis-sales-mgr-dev' },
  { label: 'Compliance Auditor', email: 'auditor@aegis.local', token: 'aegis-auditor-dev' },
];

export default function App() {
  const [tab, setTab] = useState<Tab>('overview');
  const [jwt, setJwt] = useState(localStorage.getItem('aegis_jwt') || '');
  const [user, setUser] = useState<any>(null);
  const [overview, setOverview] = useState<any>({});
  const [policies, setPolicies] = useState<any[]>([]);
  const [approvals, setApprovals] = useState<any[]>([]);
  const [appeals, setAppeals] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [keys, setKeys] = useState<any[]>([]);
  const [tenants, setTenants] = useState<any[]>([]);

  const loginPersona = async (email: string, token: string) => {
    const res = await apiFetch('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, token }) });
    localStorage.setItem('aegis_jwt', res.token);
    setJwt(res.token);
    setUser(res.user);
  };

  const loadAll = async (tok = jwt) => {
    if (!tok) return;
    try {
      const ov = await apiFetch('/api/overview', {}, tok);
      setOverview(ov);
    } catch { /* ignore role-restricted */ }
    try { setTenants((await apiFetch('/api/tenants', {}, tok)).tenants || []); } catch {}
    try { setPolicies((await apiFetch('/api/policies', {}, tok)).policies || []); } catch {}
    try { setApprovals((await apiFetch('/api/approvals', {}, tok)).approvals || []); } catch {}
    try { setAppeals((await apiFetch('/api/appeals', {}, tok)).appeals || []); } catch {}
    try { setLogs((await apiFetch('/api/audit-logs', {}, tok)).logs || []); } catch {}
    try { setKeys((await apiFetch('/api/keys', {}, tok)).keys || []); } catch {}
  };

  useEffect(() => {
    if (!jwt) {
      loginPersona(PERSONAS[0].email, PERSONAS[0].token).catch(() => {});
    } else {
      loadAll(jwt);
    }
  }, [jwt]);

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand"><Shield size={20} color="#38bdf8" /> AegisAI Control</div>
        <button className={`nav-btn ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}><Activity size={16} /> Overview</button>
        <button className={`nav-btn ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}><Lock size={16} /> SecOps DLP</button>
        <button className={`nav-btn ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}><FileCheck size={16} /> HITL & Appeals</button>
        <button className={`nav-btn ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}><Shield size={16} /> WORM Audit</button>
        <button className={`nav-btn ${tab === 'iam' ? 'active' : ''}`} onClick={() => setTab('iam')}><Key size={16} /> IAM & FinOps</button>
        <button className={`nav-btn ${tab === 'rag' ? 'active' : ''}`} onClick={() => setTab('rag')}><Database size={16} /> RAG Simulator</button>
        <button className={`nav-btn ${tab === 'workspace' ? 'active' : ''}`} onClick={() => setTab('workspace')}><Terminal size={16} /> End-User Workspace</button>

        <div style={{ marginTop: 'auto', paddingTop: 14, borderTop: '1px solid var(--border)' }}>
          <div style={{ fontSize: 11, color: 'var(--muted)', marginBottom: 6 }}>RBAC Persona Switcher</div>
          {PERSONAS.map(p => (
            <button key={p.email} className="nav-btn" style={{ padding: '5px 8px', fontSize: 12 }} onClick={() => loginPersona(p.email, p.token)}>
              {p.label}
            </button>
          ))}
        </div>
      </aside>

      <main className="main">
        {tab === 'overview' && (
          <div>
            <div className="row" style={{ justifyContent: 'space-between', marginBottom: 16 }}>
              <h2 style={{ margin: 0 }}>Enterprise AI Control Plane</h2>
              <span className={`badge ${overview.chain_valid ? 'b-ok' : 'b-danger'}`}>
                {overview.chain_valid ? 'WORM Hash Chain: VERIFIED' : 'Chain Check Pending'}
              </span>
            </div>
            {user && <p style={{ color: 'var(--muted)', fontSize: 13 }}>Signed in as <strong>{user.email}</strong> ({user.role})</p>}
            <div className="grid-4">
              <div className="card"><div className="kpi-lbl">Total Requests</div><div className="kpi-val">{overview.total_requests ?? 0}</div></div>
              <div className="card"><div className="kpi-lbl">Blocked Threats</div><div className="kpi-val">{overview.blocked_threats ?? 0}</div></div>
              <div className="card"><div className="kpi-lbl">Redacted PII</div><div className="kpi-val">{overview.redacted_pii ?? 0}</div></div>
              <div className="card"><div className="kpi-lbl">Total Cost (USD)</div><div className="kpi-val">${Number(overview.total_cost_usd ?? 0).toFixed(4)}</div></div>
            </div>
            <div className="card">
              <h3>Gateway & Resilience Status</h3>
              <p>Primary Circuit Breaker: <span className="badge b-ok">{overview.circuit_breaker || 'CLOSED'}</span> &nbsp; Pending HITL Approvals: <strong>{overview.pending_approvals ?? 0}</strong></p>
            </div>
          </div>
        )}
        {tab === 'policies' && <PoliciesTab token={jwt} policies={policies} reload={() => loadAll()} />}
        {tab === 'approvals' && <ApprovalsTab token={jwt} approvals={approvals} appeals={appeals} reload={() => loadAll()} />}
        {tab === 'audit' && <AuditTab token={jwt} logs={logs} />}
        {tab === 'iam' && <IAMFinOpsTab token={jwt} keys={keys} tenants={tenants} reload={() => loadAll()} />}
        {tab === 'rag' && <RAGSimulatorTab token={jwt} tenants={tenants} />}
        {tab === 'workspace' && <WorkspacePortal />}
      </main>
    </div>
  );
}
