import React, { useEffect, useState } from 'react'
import {
  ResponsiveContainer,
  ComposedChart,
  Line,
  Area,
  Scatter,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  ScatterChart,
} from 'recharts'
import { Activity, Search } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, formatShortTime, formatTs } from './Badges'

export default function MetricsTab({ onSelectAnomaly }) {
  const [source, setSource] = useState('openstack')
  const [service, setService] = useState('nova-api')
  const [runType, setRunType] = useState('')
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [inspectedWindow, setInspectedWindow] = useState(null)
  const [inspectLoading, setInspectLoading] = useState(false)

  useEffect(() => {
    setLoading(true)
    api
      .metrics(source, service, runType)
      .then((res) => {
        setData(res)
        if (res.selected_service !== service) setService(res.selected_service)
        setLoading(false)
      })
      .catch(() => setLoading(false))
  }, [source, service, runType])

  const handleInspect = async (point) => {
    if (!point) return
    setInspectLoading(true)
    try {
      const res = await api.inspectWindow(
        source,
        point.service || data.selected_service,
        point.run_type || 'normal',
        point.timestamp
      )
      setInspectedWindow(res)
    } finally {
      setInspectLoading(false)
    }
  }

  const metricKey = data?.primary_metric || 'log_volume'
  const chartSeries = (data?.series || []).map((pt) => ({
    ...pt,
    shortTs: formatShortTime(pt.timestamp),
    anomalyVal: pt.is_anomaly ? pt[metricKey] : null,
  }))

  const flaggedPoints = chartSeries.filter((p) => p.is_anomaly)
  const vmData = (data?.vm_duration_series || []).map((v, idx) => ({
    idx,
    ...v,
    shortTs: formatShortTime(v.timestamp),
    normalBuild: !v.is_anomaly ? v.build_seconds : null,
    anomBuild: v.is_anomaly ? v.build_seconds : null,
  }))

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">
              <Activity size={16} color="#3b82f6" /> Numerical Time-Series & Anomaly Overlay
            </div>
            <div className="card-subtitle">
              Causal rolling baseline & Isolation Forest detections. Click an anomalous window below to inspect logs.
            </div>
          </div>
          <div className="controls-bar">
            <select
              value={source}
              onChange={(e) => {
                const next = e.target.value
                setSource(next)
                setService('')
                setRunType('')
                setInspectedWindow(null)
              }}
            >
              <option value="openstack">OpenStack (infra_cloud)</option>
              <option value="apache">Apache (web_app)</option>
              <option value="openssh">OpenSSH (auth_security)</option>
            </select>

            <select value={data?.selected_service || service} onChange={(e) => setService(e.target.value)}>
              {(data?.available_services || []).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>

            <select value={runType} onChange={(e) => setRunType(e.target.value)}>
              <option value="">All runs</option>
              {(data?.available_run_types || []).map((r) => (
                <option key={r} value={r}>run: {r}</option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div style={{ padding: 30, color: 'var(--text-secondary)' }}>Loading numerical time series...</div>
        ) : (
          <div style={{ height: 320 }}>
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={chartSeries} margin={{ top: 10, right: 18, left: 0, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="shortTs" stroke="#94a3b8" fontSize={11} minTickGap={35} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  formatter={(val, name) => [val, name]}
                  labelFormatter={(lbl, payload) => {
                    const p = payload?.[0]?.payload
                    return p ? `${formatTs(p.timestamp)} (${p.run_type}) · Z=${p.rolling_zscore}` : lbl
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="rolling_upper"
                  name="Causal Upper Band (3σ)"
                  stroke="none"
                  fill="rgba(59, 130, 246, 0.12)"
                />
                <Line
                  type="monotone"
                  dataKey="rolling_mean"
                  name="Causal Rolling Mean"
                  stroke="#64748b"
                  strokeDasharray="4 4"
                  dot={false}
                  strokeWidth={1.5}
                />
                <Line
                  type="monotone"
                  dataKey={metricKey}
                  name={metricKey}
                  stroke="#38bdf8"
                  dot={false}
                  strokeWidth={1.8}
                />
                <Scatter
                  dataKey="anomalyVal"
                  name="Flagged Anomaly"
                  fill="#ef4444"
                  onClick={(e) => handleInspect(e)}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {source === 'openstack' && vmData.length > 0 && (
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">OpenStack VM Build Duration Series (Chronological Validation)</div>
              <div className="card-subtitle">
                Normal instances build in ≤ 22.91s (learned cutoff: {vmData[0]?.cutoff_seconds}s).
                5 abnormal instances stall at 27.61s – 51.59s.
              </div>
            </div>
          </div>
          <div style={{ height: 250 }}>
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 10, right: 18, left: 0, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="idx" name="Instance Index" stroke="#94a3b8" fontSize={11} />
                <YAxis dataKey="build_seconds" name="Build (s)" stroke="#94a3b8" fontSize={11} unit="s" />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8, fontSize: 12 }}
                  formatter={(v, n) => [v, n]}
                  labelFormatter={(_, payload) => {
                    const p = payload?.[0]?.payload
                    return p ? `${p.instance_id.slice(0, 8)} (${p.run_type}) @ ${formatTs(p.timestamp)}` : ''
                  }}
                />
                <ReferenceLine
                  y={vmData[0]?.cutoff_seconds || 24.41}
                  stroke="#f59e0b"
                  strokeDasharray="5 5"
                  label={{ value: `Learned Cutoff ${vmData[0]?.cutoff_seconds}s`, fill: '#fbbf24', fontSize: 11 }}
                />
                <Scatter name="Normal VM Build" data={vmData.filter((d) => !d.is_anomaly)} fill="#3b82f6" />
                <Scatter
                  name="Anomalous VM Stall"
                  data={vmData.filter((d) => d.is_anomaly)}
                  fill="#ef4444"
                  onClick={(p) => p?.anomaly_id && onSelectAnomaly(p.anomaly_id)}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div className="card-title">Flagged Metric Windows ({flaggedPoints.length})</div>
          </div>
          <div className="table-wrap" style={{ maxHeight: 310, overflowY: 'auto' }}>
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Run</th>
                  <th>{metricKey}</th>
                  <th>Z-Score</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {flaggedPoints.map((pt, i) => (
                  <tr key={i} className="clickable-row" onClick={() => handleInspect(pt)}>
                    <td className="mono">{formatTs(pt.timestamp)}</td>
                    <td>{pt.run_type}</td>
                    <td className="mono">{pt[metricKey]}</td>
                    <td className="mono">{pt.rolling_zscore}</td>
                    <td>
                      <button className="btn" style={{ padding: '3px 8px', fontSize: '0.75rem' }}>
                        <Search size={12} /> Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {flaggedPoints.length === 0 && (
                  <tr><td colSpan={5} style={{ color: 'var(--text-muted)' }}>No flagged windows in this view.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title">Time Window Inspector</div>
          </div>
          {inspectLoading && <div style={{ color: 'var(--text-secondary)' }}>Loading window logs...</div>}
          {!inspectLoading && !inspectedWindow && (
            <div style={{ color: 'var(--text-muted)', fontSize: '0.84rem' }}>
              Select any flagged row on the left (or click a red anomaly dot on the chart) to inspect the raw logs and templates in that 1-minute window.
            </div>
          )}
          {!inspectLoading && inspectedWindow && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, fontSize: '0.8rem' }}>
                <span className="badge badge-neutral mono">{formatTs(inspectedWindow.window_start)}</span>
                <span className="badge badge-neutral">Logs: {inspectedWindow.total_logs}</span>
                <span className="badge badge-critical">Errors: {inspectedWindow.error_count}</span>
                <span className="badge badge-medium">Warns: {inspectedWindow.warn_count}</span>
                {inspectedWindow.anomalies?.map((a) => (
                  <button
                    key={a.anomaly_id}
                    className="btn btn-primary"
                    style={{ padding: '2px 9px', fontSize: '0.75rem' }}
                    onClick={() => onSelectAnomaly(a.anomaly_id)}
                  >
                    <SeverityBadge severity={a.severity} /> Open Detail
                  </button>
                ))}
              </div>
              <div className="log-box">
                {(inspectedWindow.sample_logs || []).map((l, idx) => (
                  <div key={idx} style={{ marginBottom: 4 }}>
                    <span style={{ color: '#64748b' }}>[{formatTs(l.timestamp)}]</span>{' '}
                    <span style={{ color: l.level === 'ERROR' || l.level === 'CRITICAL' ? '#f87171' : '#38bdf8' }}>
                      {l.level}
                    </span>{' '}
                    {l.latency_ms > 0 && <span style={{ color: '#fbbf24' }}>({l.latency_ms}ms) </span>}
                    {l.message}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
