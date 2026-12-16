import React, { useEffect, useState } from 'react'
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  BarChart,
  Cell,
} from 'recharts'
import { FileText } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, formatShortTime, formatTs } from './Badges'

const LEVEL_COLORS = {
  INFO: '#38bdf8',
  WARN: '#eab308',
  ERROR: '#ef4444',
  CRITICAL: '#a855f7',
}

export default function LogsTab({ onSelectAnomaly }) {
  const [source, setSource] = useState('apache')
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    api
      .logsSummary(source)
      .then((res) => {
        setData(res)
        setLoading(false)
      })
      .catch(() => setLoading(false))
  }, [source])

  const volumeData = (data?.volume_series || []).map((v) => ({
    ...v,
    shortTs: formatShortTime(v.timestamp),
  }))

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <FileText size={16} color="#14b8a6" /> Log Volume, Error Frequency & Drain3 Templates
            </div>
            <div className="card-subtitle">
              Select a log dataset independently (OpenStack, Apache, or OpenSSH)
            </div>
          </div>
          <div className="controls-bar">
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="apache">Apache Logs (web_app)</option>
              <option value="openssh">OpenSSH Logs (auth_security)</option>
              <option value="openstack">OpenStack Logs (infra_cloud)</option>
            </select>
          </div>
        </div>

        {loading || !data ? (
          <div style={{ padding: 24, color: 'var(--text-secondary)' }}>Loading log analysis...</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
              <span className="badge badge-neutral">Total Logs: {data.total_logs.toLocaleString()}</span>
              <span className="badge badge-neutral">Unique Drain3 Templates: {data.unique_templates}</span>
              <span className="badge badge-neutral">Services: {data.services.join(', ')}</span>
              <span className="badge badge-critical">Anomalous Windows/Events: {data.anomalous_windows.length}</span>
            </div>

            <div className="grid-2">
              <div style={{ height: 270 }}>
                <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: 8 }}>
                  Log Volume & Error/Warn Frequency Over Time
                </div>
                <ResponsiveContainer width="100%" height="90%">
                  <ComposedChart data={volumeData} margin={{ top: 6, right: 12, left: 0, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="shortTs" stroke="#94a3b8" fontSize={11} minTickGap={30} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip
                      contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                    />
                    <Bar dataKey="log_volume" name="Log Volume" fill="rgba(59, 130, 246, 0.35)" />
                    <Line type="monotone" dataKey="error_count" name="Errors" stroke="#ef4444" dot={false} strokeWidth={1.8} />
                    <Line type="monotone" dataKey="warn_count" name="Warnings" stroke="#eab308" dot={false} strokeWidth={1.5} />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>

              <div style={{ height: 270 }}>
                <div style={{ fontSize: '0.82rem', fontWeight: 600, marginBottom: 8 }}>
                  Severity Level Distribution
                </div>
                <ResponsiveContainer width="100%" height="90%">
                  <BarChart data={data.severity_distribution} margin={{ top: 6, right: 16, left: 0, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="level" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} />
                    <Tooltip
                      contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8 }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {data.severity_distribution.map((entry, idx) => (
                        <Cell key={idx} fill={LEVEL_COLORS[entry.level] || '#64748b'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        )}
      </div>

      {data && (
        <>
          <div className="card">
            <div className="card-header">
              <div className="card-title">Most Common Drain3 Log Templates</div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Service</th>
                    <th>Extracted Log Template</th>
                    <th>Count</th>
                    <th>Share</th>
                    <th>Errors</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_templates.map((t) => (
                    <tr key={t.template_id}>
                      <td className="mono">{t.template_id}</td>
                      <td className="mono">{t.service}</td>
                      <td className="mono" style={{ maxWidth: 520, wordBreak: 'break-word' }}>{t.template}</td>
                      <td>{t.count.toLocaleString()}</td>
                      <td>{t.pct}%</td>
                      <td style={{ color: t.error_count > 0 ? '#f87171' : 'var(--text-muted)' }}>
                        {t.error_count.toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <div className="card-header">
                <div className="card-title">Anomalous Event-Frequency Windows</div>
              </div>
              <div className="table-wrap" style={{ maxHeight: 320, overflowY: 'auto' }}>
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Timestamp</th>
                      <th>Type</th>
                      <th>Observed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.anomalous_windows.map((a) => (
                      <tr
                        key={a.anomaly_id}
                        className="clickable-row"
                        onClick={() => onSelectAnomaly(a.anomaly_id)}
                      >
                        <td><SeverityBadge severity={a.severity} /></td>
                        <td className="mono">{formatTs(a.timestamp)}</td>
                        <td>{a.anomaly_type.replaceAll('_', ' ')}</td>
                        <td className="mono">{a.observed_value} (base {a.baseline_value ?? '—'})</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div className="card-title">Recent Abnormal / Error / Slow Log Events</div>
              </div>
              <div className="log-box" style={{ maxHeight: 320 }}>
                {data.recent_abnormal_logs.map((l, idx) => (
                  <div key={idx} style={{ marginBottom: 6, borderBottom: '1px solid #0f172a', paddingBottom: 4 }}>
                    <span style={{ color: '#64748b' }}>[{formatTs(l.timestamp)}]</span>{' '}
                    <span style={{ color: l.level === 'ERROR' || l.level === 'CRITICAL' ? '#f87171' : '#fbbf24' }}>
                      {l.level}
                    </span>{' '}
                    <span style={{ color: '#94a3b8' }}>({l.service}/{l.run_type})</span>{' '}
                    {l.latency_ms > 0 && <span style={{ color: '#38bdf8' }}>{l.latency_ms}ms </span>}
                    {l.message}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
