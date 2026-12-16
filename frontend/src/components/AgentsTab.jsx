import React, { useEffect, useState } from 'react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
  ScatterChart,
  Scatter,
} from 'recharts'
import { Bot, ShieldCheck, GitBranch, TrendingUp, RefreshCw, AlertTriangle, Search } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, SourceBadge, formatShortTime, formatTs } from './Badges'
import IncidentDrawer from './IncidentDrawer'

const RISK_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Moderate: '#eab308',
  Low: '#38bdf8',
}

const TRAJ_COLORS = {
  ESCALATING: '#ef4444',
  PERSISTENT: '#f97316',
  STABILIZING: '#22c55e',
  ISOLATED: '#64748b',
}

export default function AgentsTab({ onSelectAnomaly }) {
  const [summaryData, setSummaryData] = useState(null)
  const [incidentsData, setIncidentsData] = useState({ total: 0, items: [], available_services: [] })
  const [selectedChainId, setSelectedChainId] = useState(null)

  const [sourceFilter, setSourceFilter] = useState('')
  const [serviceFilter, setServiceFilter] = useState('')
  const [riskCatFilter, setRiskCatFilter] = useState('')
  const [trajFilter, setTrajFilter] = useState('')
  const [scopeFilter, setScopeFilter] = useState('')
  const [searchFilter, setSearchFilter] = useState('')
  const [verdictFilter, setVerdictFilter] = useState('ALL')

  const [running, setRunning] = useState(false)
  const [error, setError] = useState(null)

  const loadSummary = async () => {
    const res = await api.agentsSummary()
    setSummaryData(res)
  }

  const loadIncidents = async () => {
    const res = await api.incidents({
      source: sourceFilter,
      service: serviceFilter,
      risk_category: riskCatFilter,
      trajectory: trajFilter,
      correlation_scope: scopeFilter,
      search: searchFilter,
      limit: 100,
    })
    setIncidentsData(res)
  }

  useEffect(() => {
    loadSummary().catch((e) => setError(e.message))
  }, [])

  useEffect(() => {
    loadIncidents().catch((e) => setError(e.message))
  }, [sourceFilter, serviceFilter, riskCatFilter, trajFilter, scopeFilter, searchFilter])

  const handleRun = async (useLlm) => {
    setRunning(true)
    setError(null)
    try {
      const res = await api.runAgents(useLlm, 4)
      setSummaryData((prev) => ({
        ...prev,
        day1: res.day1,
        day2: res.day2,
      }))
      await loadIncidents()
    } catch (e) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  const day1Summary = summaryData?.day1?.summary || {}
  const day1Insights = (summaryData?.day1?.insights || []).filter((item) =>
    verdictFilter === 'ALL' ? true : item.verdict === verdictFilter
  )
  const day2Summary = summaryData?.day2?.summary || {}
  const osVal = day2Summary.openstack_risk_validation || {}

  const riskDistData = ['Critical', 'High', 'Moderate', 'Low'].map((name) => ({
    name,
    count: day2Summary.risk_category_counts?.[name] || 0,
    fill: RISK_COLORS[name],
  }))

  const trajDistData = ['ESCALATING', 'PERSISTENT', 'STABILIZING', 'ISOLATED'].map((name) => ({
    name,
    count: day2Summary.trajectory_counts?.[name] || 0,
    fill: TRAJ_COLORS[name],
  }))

  const timelineAll = (summaryData?.day2?.incidents || []).map((inc, idx) => ({
    idx,
    chain_id: inc.chain_id,
    risk_score: inc.risk_score,
    anomaly_count: inc.anomaly_count,
    scope: inc.correlation_scope,
    source: inc.root_cause_source,
    service: inc.root_cause_service,
    shortTs: formatShortTime(inc.aligned_window_start),
  }))

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <Bot size={17} color="#38bdf8" /> Day 2 Predictive Incident Intelligence (5-Agent LangGraph)
            </div>
            <div className="card-subtitle">
              Investigator → Critic Filter → Evidence Correlator → Failure Predictor → Preventive Action Agent · Status:{' '}
              <strong>{running ? 'Running workflow...' : 'Ready (SQLite cached)'}</strong>
            </div>
          </div>
          <div className="controls-bar">
            <button className="btn btn-primary" disabled={running} onClick={() => handleRun(true)}>
              <RefreshCw size={14} className={running ? 'spin' : ''} />
              Run Agents (Groq LLM)
            </button>
            <button className="btn" disabled={running} onClick={() => handleRun(false)}>
              Run Deterministic Graph
            </button>
          </div>
        </div>

        {error && (
          <div className="notice-banner" style={{ borderColor: '#ef4444', color: '#fecaca', marginBottom: 12 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        <div className="grid-4">
          <div className="card" style={{ background: 'var(--bg-root)' }}>
            <div className="kpi-label">Day 1 Verified Real Anomalies</div>
            <div className="kpi-value" style={{ color: '#f87171' }}>{day1Summary.real_anomalies ?? '—'}</div>
            <div className="kpi-meta">
              {day1Summary.benign_traffic_spikes_filtered ?? 0} benign spikes filtered ·{' '}
              {day1Summary.hallucinated_snippets_stripped ?? 0} hallucinations stripped
            </div>
          </div>
          <div className="card" style={{ background: 'var(--bg-root)' }}>
            <div className="kpi-label">Correlated Incident Chains</div>
            <div className="kpi-value">{day2Summary.total_correlated_chains ?? '—'}</div>
            <div className="kpi-meta">
              {day2Summary.same_domain_chains ?? 0} same-domain · {day2Summary.aligned_simulation_chains ?? 0} simulated aligned
            </div>
          </div>
          <div className="card" style={{ background: 'var(--bg-root)' }}>
            <div className="kpi-label">Escalating / High-Risk Chains</div>
            <div className="kpi-value" style={{ color: '#fb923c' }}>
              {day2Summary.trajectory_counts?.ESCALATING ?? 0}
            </div>
            <div className="kpi-meta">
              Escalating trajectories · {day2Summary.high_risk_chains_ge_70 ?? 0} chains Risk ≥ 70
            </div>
          </div>
          <div className="card" style={{ background: 'var(--bg-root)' }}>
            <div className="kpi-label">OpenStack Risk Validation</div>
            <div className="kpi-value" style={{ color: '#4ade80' }}>
              F1: {osVal.f1_score ?? 'N/A'}
            </div>
            <div className="kpi-meta">
              Abnormal mean {osVal.mean_abnormal_risk_score ?? '—'} vs Holdout normal {osVal.mean_holdout_normal_risk_score ?? '—'} (FPR={osVal.false_positive_rate ?? '—'})
            </div>
          </div>
        </div>
      </div>

      <div className="grid-3">
        <div className="card">
          <div className="card-header">
            <div className="card-title">Risk Distribution</div>
          </div>
          <div style={{ height: 210 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskDistData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8 }} />
                <Bar dataKey="count" radius={[5, 5, 0, 0]}>
                  {riskDistData.map((d, i) => <Cell key={i} fill={d.fill} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title">Trajectory Classification</div>
          </div>
          <div style={{ height: 210 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trajDistData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8 }} />
                <Bar dataKey="count" radius={[5, 5, 0, 0]}>
                  {trajDistData.map((d, i) => <Cell key={i} fill={d.fill} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title">Incident Timeline (Risk 0–100)</div>
          </div>
          <div style={{ height: 210 }}>
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="idx" name="Chain #" stroke="#94a3b8" fontSize={10} />
                <YAxis dataKey="risk_score" name="Risk" domain={[0, 100]} stroke="#94a3b8" fontSize={10} />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  labelFormatter={(_, payload) => {
                    const p = payload?.[0]?.payload
                    return p ? `${p.chain_id} (${p.source}/${p.service}) @ ${p.shortTs}` : ''
                  }}
                />
                <Scatter
                  name="Same-Domain"
                  data={timelineAll.filter((d) => d.scope === 'same_domain_causal_candidate')}
                  fill="#38bdf8"
                  onClick={(p) => p?.chain_id && setSelectedChainId(p.chain_id)}
                />
                <Scatter
                  name="Aligned Simulation"
                  data={timelineAll.filter((d) => d.scope === 'aligned_timeline_simulation_only')}
                  fill="#a855f7"
                  onClick={(p) => p?.chain_id && setSelectedChainId(p.chain_id)}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <GitBranch size={16} color="#a855f7" /> Incident Chains ({incidentsData.total} matching)
            </div>
            <div className="card-subtitle">
              Click any incident chain to view its correlation graph, root-cause candidate, risk factor breakdown, and preventive actions.
            </div>
          </div>
        </div>

        <div className="controls-bar" style={{ marginBottom: 14 }}>
          <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
            <option value="">All Sources</option>
            <option value="openstack">OpenStack</option>
            <option value="apache">Apache</option>
            <option value="openssh">OpenSSH</option>
          </select>

          <select value={serviceFilter} onChange={(e) => setServiceFilter(e.target.value)}>
            <option value="">All Services</option>
            {(incidentsData.available_services || []).map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <select value={riskCatFilter} onChange={(e) => setRiskCatFilter(e.target.value)}>
            <option value="">All Risk Levels</option>
            <option value="Critical">Critical (75–100)</option>
            <option value="High">High (55–74)</option>
            <option value="Moderate">Moderate (30–54)</option>
            <option value="Low">Low (0–29)</option>
          </select>

          <select value={trajFilter} onChange={(e) => setTrajFilter(e.target.value)}>
            <option value="">All Trajectories</option>
            <option value="ESCALATING">ESCALATING</option>
            <option value="PERSISTENT">PERSISTENT</option>
            <option value="STABILIZING">STABILIZING</option>
            <option value="ISOLATED">ISOLATED</option>
          </select>

          <select value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)}>
            <option value="">All Scopes</option>
            <option value="same_domain_causal_candidate">Same-Domain Chains</option>
            <option value="aligned_timeline_simulation_only">Aligned Timeline Simulation</option>
          </select>

          <div style={{ position: 'relative', flex: '1 1 200px' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
            <input
              type="text"
              placeholder="Search chain, issue, service..."
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              style={{ width: '100%', paddingLeft: 30 }}
            />
          </div>
        </div>

        <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Chain ID</th>
                <th>Scope</th>
                <th>Risk & Trajectory</th>
                <th>Root-Cause Candidate</th>
                <th>Anomalies</th>
                <th>Observed Issue & Priority</th>
                <th>Window (Raw)</th>
              </tr>
            </thead>
            <tbody>
              {incidentsData.items.map((inc) => (
                <tr
                  key={inc.chain_id}
                  className="clickable-row"
                  onClick={() => setSelectedChainId(inc.chain_id)}
                >
                  <td className="mono"><strong>{inc.chain_id}</strong></td>
                  <td>
                    <span className={`badge ${inc.correlation_scope === 'same_domain_causal_candidate' ? 'badge-green' : 'badge-purple'}`}>
                      {inc.correlation_scope === 'same_domain_causal_candidate' ? 'Same-Domain' : 'Aligned Sim'}
                    </span>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: 3 }}>
                      {inc.evidence_strength}
                    </div>
                  </td>
                  <td>
                    <span className={`badge ${inc.risk_score >= 75 ? 'badge-critical' : inc.risk_score >= 55 ? 'badge-high' : inc.risk_score >= 30 ? 'badge-medium' : 'badge-low'}`}>
                      <TrendingUp size={11} /> {inc.risk_score}/100 ({inc.risk_category})
                    </span>
                    <div className="mono" style={{ fontSize: '0.72rem', color: TRAJ_COLORS[inc.trajectory] || '#94a3b8', marginTop: 3 }}>
                      {inc.trajectory}
                    </div>
                  </td>
                  <td>
                    <div>{inc.root_cause_source}</div>
                    <div className="mono" style={{ color: 'var(--text-muted)' }}>{inc.root_cause_service}</div>
                  </td>
                  <td className="mono">{inc.anomaly_count}</td>
                  <td style={{ maxWidth: 320, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                    <span className="badge badge-neutral" style={{ marginRight: 6 }}>{inc.priority}</span>
                    {inc.observed_issue}
                  </td>
                  <td className="mono" style={{ fontSize: '0.74rem' }}>
                    {formatTs(inc.start_timestamp)}
                  </td>
                </tr>
              ))}
              {incidentsData.items.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}>
                    No incident chains matched the active filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <ShieldCheck size={16} color="#22c55e" /> Day 1: Investigator Findings & Critic False-Positive Filter ({day1Insights.length})
            </div>
            <div className="card-subtitle">
              Inspect verified REAL_ANOMALY citations vs. rejected BENIGN_TRAFFIC_SPIKE surges
            </div>
          </div>
          <select value={verdictFilter} onChange={(e) => setVerdictFilter(e.target.value)}>
            <option value="ALL">All Verdicts</option>
            <option value="REAL_ANOMALY">REAL_ANOMALY only</option>
            <option value="BENIGN_TRAFFIC_SPIKE">BENIGN_TRAFFIC_SPIKE only</option>
          </select>
        </div>

        <div className="table-wrap" style={{ maxHeight: 360, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Critic Verdict</th>
                <th>Severity</th>
                <th>Source / Service</th>
                <th>Critic Verification Reason</th>
                <th>Verified Proof Snippet (message + template_id)</th>
              </tr>
            </thead>
            <tbody>
              {day1Insights.map((item) => {
                const snip = item.verified_snippets?.[0]
                return (
                  <tr
                    key={item.anomaly_id}
                    className="clickable-row"
                    onClick={() => onSelectAnomaly(item.anomaly_id)}
                  >
                    <td>
                      <span className={`badge ${item.verdict === 'REAL_ANOMALY' ? 'badge-critical' : 'badge-green'}`}>
                        {item.verdict}
                      </span>
                    </td>
                    <td><SeverityBadge severity={item.severity} /></td>
                    <td>
                      <SourceBadge source={item.source} />
                      <div className="mono" style={{ color: 'var(--text-muted)', marginTop: 3 }}>{item.service}</div>
                    </td>
                    <td style={{ fontSize: '0.79rem', color: 'var(--text-secondary)', maxWidth: 290 }}>
                      {item.critic_reason}
                    </td>
                    <td className="mono" style={{ fontSize: '0.75rem', maxWidth: 380, wordBreak: 'break-word' }}>
                      {snip ? `[${snip.template_id}] ${snip.message.slice(0, 140)}` : '—'}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>

      <IncidentDrawer
        chainId={selectedChainId}
        onClose={() => setSelectedChainId(null)}
        onSelectAnomaly={(aid) => {
          setSelectedChainId(null)
          onSelectAnomaly(aid)
        }}
      />
    </div>
  )
}
