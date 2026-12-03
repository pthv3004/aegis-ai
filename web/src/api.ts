export async function apiFetch<T = any>(url: string, opts: RequestInit = {}, token?: string): Promise<T> {
  const headers: Record<string, string> = { ...(opts.headers as Record<string, string> || {}) };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const res = await fetch(url, { ...opts, headers });
  const text = await res.text();
  let data: any = text;
  try { data = JSON.parse(text); } catch { /* non-json */ }
  if (!res.ok) {
    throw new Error(data?.error?.code || data?.error || data?.message || `HTTP ${res.status}`);
  }
  return data as T;
}
