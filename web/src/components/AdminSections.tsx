import React, { useState } from 'react';
import { apiFetch } from '../api';

export const PoliciesTab: React.FC<{ token: string; policies: any[]; reload: () => void }> = ({ token, policies, reload }) => {
  const toggle = async (p: any) => {
    await apiFetch(`/api/policies/${p.rule_id}`, {
      method: 'PUT',
      body: JSON.stringify({ action: p.action, enabled: !p.enabled, pattern: p.pattern || '' }),
    }, token);
    reload();
  };
  return (
    <div className="card">
      <h3>DLP & Injection Policy Engine</h3>
      <table>
        <thead><tr><th>Rule ID</th><th>Action</th><th>Enabled</th><th>Toggle</th></tr></thead>
        <tbody>
          {policies.map(p => (
            <tr key={p.rule_id}>
              <td><code>{p.rule_id}</code></td>
              <td><span className={`badge ${p.action === 'BLOCK' ? 'b-danger' : 'b-warn'}`}>{p.action}</span></td>
              <td>{p.enabled ? 'ACTIVE' : 'DISABLED'}</td>
              <td><button className="btn btn-ghost" onClick={() => toggle(p)}>{p.enabled ? 'Disable' : 'Enable'}</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

export const ApprovalsTab: React.FC<{ token: string; approvals: any[]; appeals: any[]; reload: () => void }> = ({ token, approvals, appeals, reload }) => {
  const [err, setErr] = useState('');
  const decideApproval = async (wfId: string, approve: boolean) => {
    setErr('');
    try {
      await apiFetch(`/api/approvals/${wfId}/decide`, { method: 'POST', body: JSON.stringify({ approve, note: 'Reviewed in Console' }) }, token);
      reload();
    } catch (e: any) { setErr(e.message); }
  };
  const decideAppeal = async (id: string, approve: boolean) => {
    setErr('');
    try {
      await apiFetch(`/api/appeals/${id}/decide`, { method: 'POST', body: JSON.stringify({ approve, reviewer: 'secops@aegis.local', note: 'Console decision' }) }, token);
      reload();
    } catch (e: any) { setErr(e.message); }
  };
  return (
    <div>
      {err && <div className="card"><span className="badge b-danger">{err}</span></div>}
      <div className="card">
        <h3>HITL Tool Firewall Queue (SoD Enforced)</h3>
        <table>
          <thead><tr><th>Workflow</th><th>Actor</th><th>Tool</th><th>Risk</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            {approvals.map(a => (
              <tr key={a.workflow_id}>
                <td><code>{a.workflow_id}</code></td><td>{a.actor_name}</td><td>{a.tool_name}</td><td>{a.risk_level}</td><td>{a.status}</td>
                <td className="row">
                  <button className="btn" onClick={() => decideApproval(a.workflow_id, true)}>Approve</button>
                  <button className="btn btn-danger" onClick={() => decideApproval(a.workflow_id, false)}>Reject</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h3>Employee Quarantine Appeals</h3>
        <table>
          <thead><tr><th>Pseudonym</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            {appeals.map(ap => (
              <tr key={ap.id}>
                <td><code>{ap.actor_pseudonym}</code></td><td>{ap.reason}</td><td>{ap.status}</td>
                <td className="row">
                  <button className="btn" onClick={() => decideAppeal(ap.id, true)}>Unblock</button>
                  <button className="btn btn-danger" onClick={() => decideAppeal(ap.id, false)}>Reject</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const AuditTab: React.FC<{ token: string; logs: any[] }> = ({ token, logs }) => {
  const [unmasked, setUnmasked] = useState<string>('');
  const unmask = async (id: number) => {
    const reason = prompt('Enter Break-Glass audit reason (>= 10 chars):');
    if (!reason || reason.length < 10) return;
    const res = await apiFetch(`/api/audit/${id}/unmask`, { method: 'POST', body: JSON.stringify({ reason }) }, token);
    setUnmasked(`Audit #${id}: ${res.masked_snippet} (logged by ${res.audited_by})`);
  };
  return (
    <div className="card">
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 12 }}>
        <h3 style={{ margin: 0 }}>WORM Tamper-Evident Audit Chain</h3>
        <a className="btn btn-ghost" href="/api/audit-export" target="_blank">Export JSON</a>
      </div>
      {unmasked && <div className="card"><span className="badge b-warn">{unmasked}</span></div>}
      <table>
        <thead><tr><th>ID</th><th>Model</th><th>Action</th><th>Rules</th><th>Hash</th><th>Break-Glass</th></tr></thead>
        <tbody>
          {logs.map(l => (
            <tr key={l.id}>
              <td>{l.id}</td><td>{l.model}</td><td><span className="badge b-info">{l.action}</span></td>
              <td>{(l.rules || []).join(', ') || '—'}</td><td><code>{l.row_hash?.slice(0, 12)}</code></td>
              <td><button className="btn btn-ghost" onClick={() => unmask(l.id)}>Unmask</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};

export const IAMFinOpsTab: React.FC<{ token: string; keys: any[]; tenants: any[]; reload: () => void }> = ({ token, keys, tenants, reload }) => {
  const [name, setName] = useState('dev-agent');
  const [dept, setDept] = useState('engineering');
  const [clr, setClr] = useState(2);
  const [budget, setBudget] = useState(50);
  const [createdKey, setCreatedKey] = useState('');
  const [ksDept, setKsDept] = useState('sales');

  const createKey = async () => {
    const tid = tenants[0]?.id;
    if (!tid) return;
    const res = await apiFetch('/api/keys', {
      method: 'POST',
      body: JSON.stringify({ name, tenant_id: tid, department: dept, clearance: clr, rpm_limit: 60, monthly_budget_usd: budget }),
    }, token);
    setCreatedKey(res.api_key);
    reload();
  };

  const killDept = async () => {
    await apiFetch(`/api/departments/${ksDept}/kill-switch`, { method: 'POST' }, token);
    reload();
  };

  return (
    <div>
      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <h3 style={{ margin: 0 }}>Virtual Keys & FinOps Chargeback</h3>
          <a className="btn btn-ghost" href="/api/finops/chargeback.csv" target="_blank">Download Chargeback CSV</a>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <input value={name} onChange={e => setName(e.target.value)} placeholder="Key name" style={{ maxWidth: 160 }} />
          <input value={dept} onChange={e => setDept(e.target.value)} placeholder="Department" style={{ maxWidth: 140 }} />
          <input type="number" value={clr} onChange={e => setClr(Number(e.target.value))} style={{ maxWidth: 80 }} />
          <input type="number" value={budget} onChange={e => setBudget(Number(e.target.value))} style={{ maxWidth: 90 }} />
          <button className="btn" onClick={createKey}>Issue Key</button>
        </div>
        {createdKey && <p style={{ marginTop: 10 }}>New Key (save now): <code>{createdKey}</code></p>}
        <div className="row" style={{ marginTop: 14 }}>
          <input value={ksDept} onChange={e => setKsDept(e.target.value)} placeholder="Dept to kill" style={{ maxWidth: 180 }} />
          <button className="btn btn-danger" onClick={killDept}>Department Kill-Switch</button>
        </div>
      </div>
      <div className="card">
        <table>
          <thead><tr><th>Name</th><th>Prefix</th><th>Dept</th><th>Clearance</th><th>Spend / Budget</th><th>Status</th></tr></thead>
          <tbody>
            {keys.map(k => (
              <tr key={k.id}>
                <td>{k.name}</td><td><code>{k.key_prefix}</code></td><td>{k.department}</td><td>L{k.clearance}</td>
                <td>${k.spent_usd?.toFixed(4)} / ${k.monthly_budget_usd}</td>
                <td><span className={`badge ${k.revoked ? 'b-danger' : 'b-ok'}`}>{k.revoked ? 'REVOKED' : 'ACTIVE'}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const RAGSimulatorTab: React.FC<{ token: string; tenants: any[] }> = ({ token, tenants }) => {
  const [title, setTitle] = useState('Q4 Financial Plan');
  const [dept, setDept] = useState('finance');
  const [clr, setClr] = useState(3);
  const [content, setContent] = useState('Executive bonus pool is 2.4M USD.');
  const [query, setQuery] = useState('executive bonus pool');
  const [simDept, setSimDept] = useState('engineering');
  const [simClr, setSimClr] = useState(1);
  const [hits, setHits] = useState<any[]>([]);

  const ingest = async () => {
    await apiFetch('/api/rag/ingest', {
      method: 'POST',
      body: JSON.stringify({ tenant_id: tenants[0]?.id, title, department: dept, clearance: clr, content }),
    }, token);
    alert('Ingested & chunked!');
  };

  const simulate = async () => {
    const res = await apiFetch('/api/rag/simulate', {
      method: 'POST',
      body: JSON.stringify({ tenant_id: tenants[0]?.id, department: simDept, clearance: simClr, query }),
    }, token);
    setHits(res.hits || []);
  };

  return (
    <div>
      <div className="card">
        <h3>Ingest Confidential Document</h3>
        <div className="row" style={{ marginBottom: 8 }}>
          <input value={title} onChange={e => setTitle(e.target.value)} style={{ maxWidth: 200 }} />
          <input value={dept} onChange={e => setDept(e.target.value)} style={{ maxWidth: 140 }} />
          <input type="number" value={clr} onChange={e => setClr(Number(e.target.value))} style={{ maxWidth: 80 }} />
        </div>
        <textarea rows={2} value={content} onChange={e => setContent(e.target.value)} />
        <button className="btn" style={{ marginTop: 8 }} onClick={ingest}>Chunk & Ingest</button>
      </div>
      <div className="card">
        <h3>Permission-Aware RLS Simulator (Zero-Leak Test)</h3>
        <div className="row">
          <input value={simDept} onChange={e => setSimDept(e.target.value)} placeholder="Actor Dept" style={{ maxWidth: 150 }} />
          <input type="number" value={simClr} onChange={e => setSimClr(Number(e.target.value))} style={{ maxWidth: 80 }} />
          <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Query" style={{ maxWidth: 260 }} />
          <button className="btn" onClick={simulate}>Simulate Search</button>
        </div>
        <pre style={{ marginTop: 10 }}>{JSON.stringify(hits, null, 2)}</pre>
      </div>
    </div>
  );
};
