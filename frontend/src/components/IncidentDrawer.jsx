import React, { useEffect, useState } from 'react'
import { X, GitBranch, TrendingUp, Wrench, ShieldAlert, CheckCircle2, AlertTriangle } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, formatTs } from './Badges'

function CorrelationGraph({ graph, scope }) {
  const nodes = graph?.nodes || []
  const edges = graph?.edges || []
  if (nodes.length === 0) return null

  const nodeW = 175
  const nodeH = 66
  const gap = 58
  const svgW = Math.max(nodes.length * (nodeW + gap) - gap + 32, 340)
  const svgH = 126

  return (
    <div style={{ overflowX: 'auto', padding: '6px 2px' }}>
      <svg width={svgW} height={svgH} role="img" aria-label="Incident correlation graph">
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill={scope === 'aligned_timeline_simulation_only' ? '#a855f7' : '#38bdf8'} />
          </marker>
        </defs>
        {nodes.map((n, idx) => {
          const x = 16 + idx * (nodeW + gap)
          const y = 26
          const border = n.is_root_cause
            ? '#ef4444'
            : scope === 'aligned_timeline_simulation_only'
              ? '#a855f7'
              : '#3b82f6'
          const edge = edges[idx]
          return (
            <g key={n.id}>
              {edge && (
                <>
                  <line
                    x1={x + nodeW}
                    y1={y + nodeH / 2}
                    x2={x + nodeW + gap - 4}
                    y2={y + nodeH / 2}
                    stroke={scope === 'aligned_timeline_simulation_only' ? '#a855f7' : '#38bdf8'}
                    strokeWidth="2"
                    strokeDasharray={scope === 'aligned_timeline_simulation_only' ? '4 3' : undefined}
                    markerEnd="url(#arrow)"
                  />
                  <text
                    x={x + nodeW + gap / 2}
                    y={y + nodeH / 2 - 8}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize="9"
                  >
                    {edge.label.slice(0, 14)}
                  </text>
                </>
              )}
              <rect
                x={x}
                y={y}
                width={nodeW}
                height={nodeH}
                rx="9"
                fill="#0b1222"
                stroke={border}
                strokeWidth={n.is_root_cause ? 2 : 1.2}
              />
              {n.is_root_cause && (
                <text x={x + 10} y={y + 15} fill="#fca5a5" fontSize="9.5" fontWeight="700">
                  ROOT CAUSE CANDIDATE
                </text>
              )}
              <text x={x + 10} y={y + (n.is_root_cause ? 32 : 24)} fill="#f1f5f9" fontSize="11.5" fontWeight="600">
                {n.source} / {n.service}
              </text>
              <text x={x + 10} y={y + (n.is_root_cause ? 48 : 42)} fill="#94a3b8" fontSize="10">
                {n.anomaly_type.slice(0, 24)}
              </text>
              <text x={x + 10} y={y + 60} fill="#64748b" fontSize="9.5">
                {n.severity} · {formatTs(n.timestamp).slice(11)}
              </text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}

export default function IncidentDrawer({ chainId, onClose, onSelectAnomaly }) {
  const [detail, setDetail] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (!chainId) return
    let cancelled = false
    setLoading(true)
    setError(null)
    api
      .incidentDetail(chainId)
      .then((res) => {
        if (!cancelled) {
          setDetail(res)
          setLoading(false)
        }
      })
      .catch((e) => {
        if (!cancelled) {
          setError(e.message)
          setLoading(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [chainId])

  if (!chainId) return null

  const inc = detail?.incident
  const rec = detail?.preventive_recommendations
  const root = inc?.root_cause_candidate

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: 4 }}>
              DAY 2 INCIDENT CHAIN INVESTIGATION
            </div>
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>
              {inc ? `${inc.chain_id} — ${inc.root_cause_source} / ${inc.root_cause_service}` : chainId}
            </h2>
          </div>
          <button className="btn" onClick={onClose}>
            <X size={16} /> Close
          </button>
        </div>

        {loading && <div className="card">Loading incident chain details...</div>}
        {error && (
          <div className="notice-banner" style={{ borderColor: '#ef4444', color: '#fecaca' }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {inc && (
          <>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              <span className={`badge ${inc.risk_score >= 75 ? 'badge-critical' : inc.risk_score >= 55 ? 'badge-high' : 'badge-medium'}`}>
                <TrendingUp size={12} /> Risk {inc.risk_score}/100 ({inc.risk_category})
              </span>
              <span className="badge badge-neutral">Trajectory: {inc.trajectory}</span>
              <span className="badge badge-neutral">Priority: {inc.priority}</span>
              <span className={`badge ${inc.correlation_scope === 'same_domain_causal_candidate' ? 'badge-green' : 'badge-purple'}`}>
                {inc.correlation_scope === 'same_domain_causal_candidate' ? 'Same-Domain Chain' : 'Aligned Timeline Simulation'}
              </span>
              <span className="badge badge-neutral">Evidence: {inc.evidence_strength}</span>
            </div>

            <div className="card" style={{ padding: 14 }}>
              <div className="card-title" style={{ marginBottom: 6 }}>
                <GitBranch size={15} color="#38bdf8" /> Correlation Graph & Evidence
              </div>
              <div style={{ fontSize: '0.79rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                {inc.scope_note}
              </div>
              <CorrelationGraph graph={inc.graph} scope={inc.correlation_scope} />
              <ul style={{ margin: '8px 0 0 18px', padding: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                {(inc.correlation_evidence || []).map((ev, i) => (
                  <li key={i} style={{ marginBottom: 3 }}>
                    <span className="mono" style={{ color: '#38bdf8' }}>[{ev.type}]</span> {ev.detail}
                  </li>
                ))}
              </ul>
            </div>

            {root && (
              <div className="card" style={{ padding: 14 }}>
                <div className="card-title" style={{ marginBottom: 6 }}>
                  <ShieldAlert size={15} color="#ef4444" /> Root-Cause Candidate Details
                </div>
                <div style={{ fontSize: '0.82rem', lineHeight: 1.5, color: 'var(--text-secondary)' }}>
                  <div><strong>Candidate:</strong> {root.source} / {root.service} · <span className="mono">{root.anomaly_type}</span> (<SeverityBadge severity={root.severity} />)</div>
                  <div style={{ marginTop: 4 }}>{root.rationale}</div>
                </div>
              </div>
            )}

            <div className="card" style={{ padding: 14 }}>
              <div className="card-title" style={{ marginBottom: 6 }}>
                <TrendingUp size={15} color="#f97316" /> Risk Breakdown & Trend Measurements
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: 10 }}>
                {inc.risk_score_note} · Lead time: <strong>{inc.projected_lead_time_category}</strong>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {(inc.contributing_factors || []).map((f, idx) => (
                  <div key={idx} style={{ fontSize: '0.8rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                      <span><strong>{f.factor}</strong> <span className="mono" style={{ color: 'var(--text-muted)' }}>({f.raw_value})</span></span>
                      <span className="mono"><strong>{f.points}</strong> / {f.max_points} pts</span>
                    </div>
                    <div style={{ height: 6, background: '#1e293b', borderRadius: 4, overflow: 'hidden' }}>
                      <div style={{ width: `${Math.min((f.points / Math.max(f.max_points, 1)) * 100, 100)}%`, height: '100%', background: '#3b82f6' }} />
                    </div>
                  </div>
                ))}
              </div>
              {inc.trend_measurements && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                  <span className="badge badge-neutral mono">err_slope: {inc.trend_measurements.err_slope}</span>
                  <span className="badge badge-neutral mono">err_rate_slope: {inc.trend_measurements.error_rate_slope}</span>
                  <span className="badge badge-neutral mono">lat_slope: {inc.trend_measurements.latency_slope_ms_per_min}ms/m</span>
                  <span className="badge badge-neutral mono">auth_slope: {inc.trend_measurements.auth_failure_slope}</span>
                  <span className="badge badge-neutral mono">duration: {inc.trend_measurements.duration_min}m</span>
                </div>
              )}
            </div>

            {rec && (
              <div className="card" style={{ padding: 14 }}>
                <div className="card-header" style={{ marginBottom: 8 }}>
                  <div className="card-title">
                    <Wrench size={15} color="#22c55e" /> Preventive Recommendations ({rec.priority})
                  </div>
                  <span className="badge badge-neutral">{rec.generated_by}</span>
                </div>
                <div style={{ fontSize: '0.83rem', marginBottom: 8 }}>{rec.observed_issue}</div>
                <div style={{ fontSize: '0.8rem', marginBottom: 8 }}>
                  <strong>Investigation Steps:</strong>
                  <ol style={{ margin: '4px 0 0 18px', padding: 0, color: 'var(--text-secondary)' }}>
                    {(rec.investigation_steps || []).map((st, idx) => (
                      <li key={idx} style={{ marginBottom: 3 }}>{st}</li>
                    ))}
                  </ol>
                </div>
                <div style={{ fontSize: '0.8rem' }}>
                  <strong>Prioritized Preventive Actions:</strong>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 6 }}>
                    {(rec.preventive_actions || []).map((pa, idx) => (
                      <div key={idx} style={{ background: '#0b1222', border: '1px solid var(--border)', borderRadius: 8, padding: 9 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 3 }}>
                          <span className={`badge ${pa.priority === 'P0' ? 'badge-critical' : pa.priority === 'P1' ? 'badge-high' : 'badge-medium'}`}>
                            {pa.priority}
                          </span>
                          <strong style={{ color: '#86efac' }}>{pa.action}</strong>
                        </div>
                        <div style={{ color: 'var(--text-secondary)', fontSize: '0.78rem' }}>{pa.rationale}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            <div className="card" style={{ padding: 14 }}>
              <div className="card-title" style={{ marginBottom: 8 }}>
                <CheckCircle2 size={15} color="#38bdf8" /> Associated Anomalies ({detail.associated_anomalies?.length || 0})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {(detail.associated_anomalies || []).map((a) => (
                  <button
                    key={a.anomaly_id}
                    className="btn"
                    style={{ padding: '4px 9px', fontSize: '0.76rem' }}
                    onClick={() => onSelectAnomaly(a.anomaly_id)}
                  >
                    <SeverityBadge severity={a.severity} /> {a.service}: {a.anomaly_type} ({formatTs(a.timestamp).slice(11)})
                  </button>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
