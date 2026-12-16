import React, { useEffect, useState } from 'react'
import { Search, Filter } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, SignalBadge, formatTs } from './Badges'

export default function AnomaliesTab({ onSelectAnomaly }) {
  const [source, setSource] = useState('')
  const [severity, setSeverity] = useState('')
  const [anomalyType, setAnomalyType] = useState('')
  const [signalClass, setSignalClass] = useState('')
  const [search, setSearch] = useState('')
  const [data, setData] = useState({ total: 0, items: [], available_anomaly_types: [] })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    api
      .anomalies({
        source,
        severity,
        anomaly_type: anomalyType,
        signal_class: signalClass,
        search,
        limit: 250,
      })
      .then((res) => {
        if (!cancelled) {
          setData(res)
          setLoading(false)
        }
      })
      .catch(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [source, severity, anomalyType, signalClass, search])

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <Filter size={16} color="#3b82f6" /> Anomaly Explorer ({data.total} matching)
            </div>
            <div className="card-subtitle">
              Scores represent uncalibrated model deviation / Isolation Forest scores (not failure probabilities). Click any row to inspect evidence & AI insights.
            </div>
          </div>
        </div>

        <div className="controls-bar" style={{ marginBottom: 14 }}>
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All Sources</option>
            <option value="openstack">OpenStack (infra_cloud)</option>
            <option value="apache">Apache (web_app)</option>
            <option value="openssh">OpenSSH (auth_security)</option>
          </select>

          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select value={signalClass} onChange={(e) => setSignalClass(e.target.value)}>
            <option value="">All Signal Classes</option>
            <option value="confirmed_labelled_disturbance">Labelled Disturbance</option>
            <option value="observed_anomaly">Observed Anomaly</option>
            <option value="warning_signal">Warning Signal</option>
          </select>

          <select value={anomalyType} onChange={(e) => setAnomalyType(e.target.value)}>
            <option value="">All Anomaly Types</option>
            {(data.available_anomaly_types || []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <div style={{ position: 'relative', flex: '1 1 220px' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--text-muted)' }} />
            <input
              type="text"
              placeholder="Search metric, template, IP, instance..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ width: '100%', paddingLeft: 30 }}
            />
          </div>
        </div>

        {loading ? (
          <div style={{ padding: 24, color: 'var(--text-secondary)' }}>Loading anomalies...</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Signal Class</th>
                  <th>Source / Service</th>
                  <th>Timestamp</th>
                  <th>Type</th>
                  <th>Affected Metric / Template</th>
                  <th>Observed / Baseline</th>
                  <th>Detector Score</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr
                    key={a.anomaly_id}
                    className="clickable-row"
                    onClick={() => onSelectAnomaly(a.anomaly_id)}
                  >
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td><SignalBadge signalClass={a.signal_class} /></td>
                    <td>
                      <div>{a.source} <span style={{ color: 'var(--text-muted)', fontSize: '0.74rem' }}>({a.run_type})</span></div>
                      <div className="mono" style={{ color: 'var(--text-muted)' }}>{a.service}</div>
                    </td>
                    <td className="mono">{formatTs(a.timestamp)}</td>
                    <td>{a.anomaly_type.replaceAll('_', ' ')}</td>
                    <td className="mono" style={{ maxWidth: 280, wordBreak: 'break-word' }}>
                      {a.affected_metric_or_template}
                    </td>
                    <td className="mono">
                      {a.observed_value} / {a.baseline_value ?? '—'}
                    </td>
                    <td className="mono">
                      <strong>{a.anomaly_score}</strong>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{a.detector}</div>
                    </td>
                  </tr>
                ))}
                {data.items.length === 0 && (
                  <tr>
                    <td colSpan={8} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: 24 }}>
                      No anomalies matched the active filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
