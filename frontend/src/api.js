const API_BASE = '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`API ${res.status}: ${text}`);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  overview: () => request('/overview'),
  metrics: (source, service = '', runType = '') => {
    const p = new URLSearchParams({ source });
    if (service) p.set('service', service);
    if (runType) p.set('run_type', runType);
    return request(`/metrics?${p.toString()}`);
  },
  inspectWindow: (source, service, runType, timestamp) => {
    const p = new URLSearchParams({ source, service, run_type: runType, timestamp });
    return request(`/metrics/window?${p.toString()}`);
  },
  logsSummary: (source) => request(`/logs/summary?source=${encodeURIComponent(source)}`),
  anomalies: (filters = {}) => {
    const p = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
    });
    return request(`/anomalies?${p.toString()}`);
  },
  anomalyDetail: (id) => request(`/anomalies/${encodeURIComponent(id)}`),
  explainAnomaly: (id, useLlm = true, force = false) =>
    request(`/anomalies/${encodeURIComponent(id)}/explain?use_llm=${useLlm}&force=${force}`, {
      method: 'POST',
    }),
  evaluation: () => request('/evaluation'),
  agentsSummary: () => request('/agents/summary'),
  incidents: (filters = {}) => {
    const p = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
    });
    return request(`/incidents?${p.toString()}`);
  },
  incidentDetail: (chainId) => request(`/incidents/${encodeURIComponent(chainId)}`),
  runAgents: (useLlm = true, llmBudget = 4) =>
    request(`/agents/run?use_llm=${useLlm}&llm_budget=${llmBudget}`, { method: 'POST' }),
  refreshPipeline: () => request('/pipeline/refresh', { method: 'POST' }),
};
