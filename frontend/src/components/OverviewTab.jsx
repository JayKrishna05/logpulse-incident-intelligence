import React from 'react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from 'recharts'
import { ShieldAlert, Activity, Database, CheckCircle2, Info } from 'lucide-react'
import { SeverityBadge, SignalBadge, SourceBadge, formatTs } from './Badges'

const SEV_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
}

export default function OverviewTab({ overview, onSelectAnomaly }) {
  if (!overview) return null
  const { summary, recent_anomalies = [], evaluation_highlights = {} } = overview
  const sevCounts = summary.severity_counts || {}
  const srcCounts = summary.source_counts || {}
  const loadingMeta = summary.dataset_loading || {}
  const instEval = evaluation_highlights.openstack_instance_eval || {}
  const holdoutCheck = evaluation_highlights.openstack_holdout_check || {}

  const sourceChartData = [
    { name: 'OpenStack', anomalies: srcCounts.openstack || 0, fill: '#3b82f6' },
    { name: 'OpenSSH', anomalies: srcCounts.openssh || 0, fill: '#ef4444' },
    { name: 'Apache', anomalies: srcCounts.apache || 0, fill: '#14b8a6' },
  ]

  const sevChartData = ['Critical', 'High', 'Medium', 'Low'].map((name) => ({
    name,
    value: sevCounts[name] || 0,
    color: SEV_COLORS[name],
  }))

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="notice-banner">
        <Info size={18} style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <strong>Independent-Source Integrity:</strong> {evaluation_highlights.data_integrity_note}{' '}
          Removed <strong>{loadingMeta.removed_duplicate_rows?.toLocaleString() || 0}</strong> duplicate prefix rows
          (<span className="mono">{loadingMeta.duplicate_file_excluded || 'none'}</span>) so evaluation and counts remain leakage-free.
        </div>
      </div>

      <div className="grid-4">
        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Total Anomalies Detected</span>
            <ShieldAlert size={16} color="#ef4444" />
          </div>
          <div className="kpi-value">{summary.total_anomalies}</div>
          <div className="kpi-meta">
            Critical {sevCounts.Critical || 0} · High {sevCounts.High || 0} · Med {sevCounts.Medium || 0} · Low {sevCounts.Low || 0}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Analysed Log Records</span>
            <Database size={16} color="#3b82f6" />
          </div>
          <div className="kpi-value">{(loadingMeta.deduplicated_rows || 0).toLocaleString()}</div>
          <div className="kpi-meta">
            {summary.window_rows_analyzed?.toLocaleString()} 1-min windows across 3 independent datasets
          </div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>OpenStack Labelled Validation</span>
            <CheckCircle2 size={16} color="#22c55e" />
          </div>
          <div className="kpi-value" style={{ color: '#4ade80' }}>
            F1: {instEval.f1_score ?? 'N/A'}
          </div>
          <div className="kpi-meta">
            P={instEval.precision} · R={instEval.recall} · Holdout window FPR={holdoutCheck.window_fpr}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Signal Classification Mix</span>
            <Activity size={16} color="#06b6d4" />
          </div>
          <div className="kpi-value">
            {summary.signal_class_counts?.confirmed_labelled_disturbance || 0}
          </div>
          <div className="kpi-meta">
            Labelled disturbances · {summary.signal_class_counts?.observed_anomaly || 0} observed ·{' '}
            {summary.signal_class_counts?.warning_signal || 0} warning signals
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">Anomaly Distribution by Source</div>
              <div className="card-subtitle">Each environment analyzed strictly independently</div>
            </div>
          </div>
          <div style={{ height: 240 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sourceChartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8 }}
                />
                <Bar dataKey="anomalies" radius={[6, 6, 0, 0]}>
                  {sourceChartData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <div className="card-title">Severity Breakdown</div>
              <div className="card-subtitle">Rule-based severity from deviation, duration & consensus</div>
            </div>
          </div>
          <div style={{ height: 240, display: 'flex', alignItems: 'center' }}>
            <ResponsiveContainer width="60%" height="100%">
              <PieChart>
                <Pie
                  data={sevChartData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={3}
                >
                  {sevChartData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid #334155', borderRadius: 8 }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {sevChartData.map((s) => (
                <div key={s.name} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.84rem' }}>
                  <span className="dot" style={{ background: s.color }} />
                  <span style={{ width: 65 }}>{s.name}</span>
                  <strong>{s.value}</strong>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">Dataset Processing Status</div>
            <div className="card-subtitle">Pipeline coverage and ground-truth label availability</div>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Dataset Source</th>
                <th>Domain Type</th>
                <th>Rows Analysed</th>
                <th>Anomalies Flagged</th>
                <th>Validation Basis</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {(summary.datasets || []).map((ds) => (
                <tr key={ds.source}>
                  <td><SourceBadge source={ds.source} /></td>
                  <td className="mono">{ds.source_type}</td>
                  <td>{ds.rows_analyzed.toLocaleString()}</td>
                  <td><strong>{ds.anomalies_detected}</strong></td>
                  <td style={{ color: 'var(--text-secondary)' }}>{ds.label_status}</td>
                  <td><span className="badge badge-green">{ds.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <div className="card-title">Highest-Priority & Recent Detected Anomalies</div>
            <div className="card-subtitle">Click any row to inspect supporting log evidence and AI insights</div>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Signal Class</th>
                <th>Source / Service</th>
                <th>Timestamp</th>
                <th>Anomaly Type</th>
                <th>Observed vs Baseline</th>
                <th>Score</th>
              </tr>
            </thead>
            <tbody>
              {recent_anomalies.map((a) => (
                <tr
                  key={a.anomaly_id}
                  className="clickable-row"
                  onClick={() => onSelectAnomaly(a.anomaly_id)}
                >
                  <td><SeverityBadge severity={a.severity} /></td>
                  <td><SignalBadge signalClass={a.signal_class} /></td>
                  <td>
                    <div>{a.source}</div>
                    <div className="mono" style={{ color: 'var(--text-muted)' }}>{a.service}</div>
                  </td>
                  <td className="mono">{formatTs(a.timestamp)}</td>
                  <td>{a.anomaly_type.replaceAll('_', ' ')}</td>
                  <td className="mono">
                    {a.observed_value} <span style={{ color: 'var(--text-muted)' }}>vs {a.baseline_value ?? '—'}</span>
                  </td>
                  <td className="mono">{a.anomaly_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
