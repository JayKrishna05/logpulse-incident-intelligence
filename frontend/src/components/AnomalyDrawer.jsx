import React, { useEffect, useState } from 'react'
import { Sparkles, X, RefreshCw, Terminal, CheckCircle2, AlertTriangle } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, SignalBadge, SourceBadge, formatTs } from './Badges'

export default function AnomalyDrawer({ anomalyId, onClose }) {
  const [detail, setDetail] = useState(null)
  const [insight, setInsight] = useState(null)
  const [loading, setLoading] = useState(true)
  const [explaining, setExplaining] = useState(false)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (!anomalyId) return
    let cancelled = false
    setLoading(true)
    setError(null)
    api
      .anomalyDetail(anomalyId)
      .then((res) => {
        if (cancelled) return
        setDetail(res)
        setInsight(res.cached_insight || null)
        setLoading(false)
      })
      .catch((err) => {
        if (cancelled) return
        setError(err.message)
        setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [anomalyId])

  const handleExplain = async (useLlm = true, force = false) => {
    setExplaining(true)
    setError(null)
    try {
      const res = await api.explainAnomaly(anomalyId, useLlm, force)
      setInsight(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setExplaining(false)
    }
  }

  if (!anomalyId) return null

  const anom = detail?.anomaly
  const evidence = anom?.supporting_evidence || {}

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
          <div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: 4 }}>
              ANOMALY INVESTIGATION DRAWER
            </div>
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>
              {anom ? anom.anomaly_type.replaceAll('_', ' ') : anomalyId}
            </h2>
          </div>
          <button className="btn" onClick={onClose} aria-label="Close drawer">
            <X size={16} /> Close
          </button>
        </div>

        {loading && <div className="card">Loading anomaly evidence and log snippets...</div>}
        {error && (
          <div className="notice-banner" style={{ borderColor: '#ef4444', color: '#fecaca' }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {anom && (
          <>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              <SeverityBadge severity={anom.severity} />
              <SignalBadge signalClass={anom.signal_class} />
              <SourceBadge source={anom.source} />
              <span className="badge badge-neutral">{anom.service}</span>
              <span className="badge badge-neutral">run: {anom.run_type}</span>
            </div>

            <div className="grid-2">
              <div className="card" style={{ padding: 12 }}>
                <div className="kpi-label">Observed vs Baseline</div>
                <div style={{ fontSize: '1.2rem', fontWeight: 700, marginTop: 4 }}>
                  {anom.observed_value}{' '}
                  <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', fontWeight: 400 }}>
                    (baseline: {anom.baseline_value ?? 'N/A'})
                  </span>
                </div>
                <div className="kpi-meta" style={{ marginTop: 4 }}>
                  Target: <span className="mono">{anom.affected_metric_or_template}</span>
                </div>
              </div>
              <div className="card" style={{ padding: 12 }}>
                <div className="kpi-label">Detector Score (Uncalibrated)</div>
                <div style={{ fontSize: '1.2rem', fontWeight: 700, marginTop: 4 }}>
                  {anom.anomaly_score}
                </div>
                <div className="kpi-meta" style={{ marginTop: 4 }}>
                  {anom.detector} · {formatTs(anom.timestamp)}
                </div>
              </div>
            </div>

            <div className="card" style={{ padding: 14 }}>
              <div className="card-title" style={{ marginBottom: 8 }}>
                Supporting Evidence
              </div>
              <div style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {anom.explanation}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10 }}>
                {evidence.z_score !== undefined && (
                  <span className="badge badge-neutral">Z-score: {evidence.z_score}</span>
                )}
                {evidence.if_score !== undefined && (
                  <span className="badge badge-neutral">IF outlier score: {evidence.if_score}</span>
                )}
                {evidence.log_volume !== undefined && (
                  <span className="badge badge-neutral">Window logs: {evidence.log_volume}</span>
                )}
                {evidence.error_count !== undefined && (
                  <span className="badge badge-neutral">Errors: {evidence.error_count}</span>
                )}
                {evidence.instance_id && (
                  <span className="badge badge-neutral mono">Instance: {evidence.instance_id}</span>
                )}
              </div>
              {Array.isArray(evidence.top_ips) && evidence.top_ips.length > 0 && (
                <div style={{ marginTop: 10, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                  <strong>Top IPs:</strong>{' '}
                  {evidence.top_ips.map(([ip, cnt]) => `${ip} (${cnt})`).join(', ')}
                </div>
              )}
            </div>

            <div className="card" style={{ padding: 14 }}>
              <div className="card-header" style={{ marginBottom: 10 }}>
                <div>
                  <div className="card-title">
                    <Sparkles size={16} color="#38bdf8" /> AI Incident Insights
                  </div>
                  <div className="card-subtitle">
                    Explains observed pipeline results only (Groq LLM + deterministic fallback)
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    className="btn btn-primary"
                    disabled={explaining}
                    onClick={() => handleExplain(true, true)}
                  >
                    <RefreshCw size={14} className={explaining ? 'spin' : ''} />
                    {insight ? 'Regenerate AI' : 'Generate AI Insight'}
                  </button>
                  <button
                    className="btn"
                    disabled={explaining}
                    onClick={() => handleExplain(false, true)}
                  >
                    Deterministic
                  </button>
                </div>
              </div>

              {insight ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: '0.83rem' }}>
                  <div>
                    <span className="badge badge-green">Source: {insight.generated_by}</span>
                    {insight.fallback_reason && (
                      <span className="badge badge-medium" style={{ marginLeft: 8 }}>
                        {insight.fallback_reason}
                      </span>
                    )}
                  </div>
                  <p style={{ margin: 0, lineHeight: 1.55 }}>{insight.summary}</p>
                  {insight.evidence_points?.length > 0 && (
                    <div>
                      <strong>Key Evidence:</strong>
                      <ul style={{ margin: '4px 0 0 18px', padding: 0, color: 'var(--text-secondary)' }}>
                        {insight.evidence_points.map((pt, i) => (
                          <li key={i} style={{ marginBottom: 3 }}>{pt}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div>
                    <strong>Investigation Steps:</strong>
                    <ol style={{ margin: '4px 0 0 18px', padding: 0, color: 'var(--text-secondary)' }}>
                      {(insight.investigation_steps || []).map((st, i) => (
                        <li key={i} style={{ marginBottom: 3 }}>{st}</li>
                      ))}
                    </ol>
                  </div>
                  <div>
                    <strong>Preventive Actions:</strong>
                    <ul style={{ margin: '4px 0 0 18px', padding: 0, color: '#86efac' }}>
                      {(insight.preventive_actions || []).map((act, i) => (
                        <li key={i} style={{ marginBottom: 3 }}>{act}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : (
                <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
                    <CheckCircle2 size={14} color="#22c55e" />
                    Deterministic baseline investigation steps ready:
                  </div>
                  <ol style={{ margin: '4px 0 0 18px', padding: 0 }}>
                    {(anom.investigation_steps || []).map((s, idx) => (
                      <li key={idx} style={{ marginBottom: 3 }}>{s}</li>
                    ))}
                  </ol>
                </div>
              )}
            </div>

            <div className="card" style={{ padding: 14 }}>
              <div className="card-title" style={{ marginBottom: 8 }}>
                <Terminal size={15} /> Contextual Raw Log Snippets ({detail.raw_log_snippets?.length || 0})
              </div>
              <div className="log-box">
                {(detail.raw_log_snippets || []).map((line, i) => (
                  <div key={i} style={{ marginBottom: 5, borderBottom: '1px solid #0f172a', paddingBottom: 4 }}>
                    <span style={{ color: '#64748b' }}>[{formatTs(line.timestamp)}]</span>{' '}
                    <span style={{ color: line.level === 'ERROR' || line.level === 'CRITICAL' ? '#f87171' : '#38bdf8' }}>
                      {line.level}
                    </span>{' '}
                    {line.latency_ms > 0 && (
                      <span style={{ color: '#fbbf24' }}>({line.latency_ms}ms) </span>
                    )}
                    <span>{line.message}</span>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
