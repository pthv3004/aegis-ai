import React, { useState } from 'react';
import { apiFetch } from '../api';

export const WorkspacePortal: React.FC = () => {
  const [vk, setVk] = useState(localStorage.getItem('aegis_vk') || '');
  const [me, setMe] = useState<any>(null);
  const [requests, setRequests] = useState<any[]>([]);
  const [prompt, setPrompt] = useState('Summarize Q4 roadmap for alice@acme.com');
  const [useRAG, setUseRAG] = useState(false);
  const [inspectOut, setInspectOut] = useState<any>(null);
  const [chatOut, setChatOut] = useState<string>('');
  const [appealReason, setAppealReason] = useState('');
  const [msg, setMsg] = useState('');

  const loadMe = async () => {
    setMsg('');
    try {
      localStorage.setItem('aegis_vk', vk);
      const m = await apiFetch('/workspace/api/me', {}, vk);
      setMe(m.virtual_key);
      const r = await apiFetch('/workspace/api/requests', {}, vk);
      setRequests(r.requests || []);
    } catch (e: any) { setMsg(e.message); }
  };

  const runInspect = async () => {
    setMsg('');
    try {
      const res = await apiFetch('/v1/inspect', { method: 'POST', body: JSON.stringify({ text: prompt }) }, vk);
      setInspectOut(res);
    } catch (e: any) { setMsg(e.message); }
  };

  const runChat = async () => {
    setMsg('');
    setChatOut('Sending...');
    try {
      const res = await apiFetch('/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: 'gpt-4o-mini', use_rag: useRAG, messages: [{ role: 'user', content: prompt }] }),
      }, vk);
      setChatOut(JSON.stringify(res, null, 2));
      await loadMe();
    } catch (e: any) { setChatOut(`Blocked/Error: ${e.message}`); }
  };

  const submitAppeal = async () => {
    try {
      await apiFetch('/workspace/api/appeals', { method: 'POST', body: JSON.stringify({ reason: appealReason }) }, vk);
      setAppealReason('');
      setMsg('Appeal submitted for SecOps review.');
    } catch (e: any) { setMsg(e.message); }
  };

  return (
    <div>
      <h2>End-User AI Workspace</h2>
      <div className="card">
        <div className="row">
          <input value={vk} onChange={e => setVk(e.target.value)} placeholder="Paste your Virtual Key (agw_...)" style={{ maxWidth: 420 }} />
          <button className="btn" onClick={loadMe}>Connect Key</button>
          {msg && <span className="badge b-info">{msg}</span>}
        </div>
        {me && (
          <div className="grid-4" style={{ marginTop: 14, marginBottom: 0 }}>
            <div className="card"><div className="kpi-lbl">Department / Clearance</div><div className="kpi-val">{me.department} · L{me.clearance}</div></div>
            <div className="card"><div className="kpi-lbl">Monthly Budget</div><div className="kpi-val">${me.spent_usd?.toFixed(4)} / ${me.monthly_budget_usd}</div></div>
            <div className="card"><div className="kpi-lbl">RPM Limit</div><div className="kpi-val">{me.rpm_limit}</div></div>
            <div className="card"><div className="kpi-lbl">Risk Score</div><div className="kpi-val">{me.risk_score} {me.revoked ? '(QUARANTINED)' : ''}</div></div>
          </div>
        )}
      </div>

      <div className="card">
        <h3>Safe AI Prompt & DLP Pre-Flight Tester</h3>
        <textarea rows={3} value={prompt} onChange={e => setPrompt(e.target.value)} />
        <div className="row" style={{ marginTop: 10 }}>
          <label className="row" style={{ fontSize: 13 }}><input type="checkbox" checked={useRAG} onChange={e => setUseRAG(e.target.checked)} style={{ width: 'auto' }} /> Enable Permission-Aware RAG</label>
          <button className="btn btn-ghost" onClick={runInspect}>DLP Inspect Only</button>
          <button className="btn" onClick={runChat}>Send to AI Gateway</button>
        </div>
        {inspectOut && <pre style={{ marginTop: 10, overflowX: 'auto' }}>{JSON.stringify(inspectOut, null, 2)}</pre>}
        {chatOut && <pre style={{ marginTop: 10, overflowX: 'auto' }}>{chatOut}</pre>}
      </div>

      <div className="card">
        <h3>Submit False-Positive / Quarantine Appeal</h3>
        <div className="row">
          <input value={appealReason} onChange={e => setAppealReason(e.target.value)} placeholder="Explain business justification for unblock..." style={{ maxWidth: 460 }} />
          <button className="btn" onClick={submitAppeal}>Submit Appeal</button>
        </div>
      </div>

      <div className="card">
        <h3>My Recent Requests ({requests.length})</h3>
        <table>
          <thead><tr><th>Trace</th><th>Model</th><th>Action</th><th>Rules</th><th>Latency</th></tr></thead>
          <tbody>
            {requests.map(r => (
              <tr key={r.id}><td><code>{r.trace_id?.slice(0, 8)}</code></td><td>{r.model}</td><td><span className="badge b-info">{r.action}</span></td><td>{(r.rules || []).join(', ') || '—'}</td><td>{r.latency_ms?.toFixed(1)}ms</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
