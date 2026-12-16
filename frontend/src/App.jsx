import React, { useEffect, useState } from 'react'
import {
  Activity,
  BarChart3,
  Bot,
  FileText,
  ShieldAlert,
  Sparkles,
  RefreshCw,
} from 'lucide-react'
import { api } from './api'
import OverviewTab from './components/OverviewTab'
import MetricsTab from './components/MetricsTab'
import LogsTab from './components/LogsTab'
import AnomaliesTab from './components/AnomaliesTab'
import InsightsTab from './components/InsightsTab'
import AgentsTab from './components/AgentsTab'
import AnomalyDrawer from './components/AnomalyDrawer'

const TABS = [
  { id: 'overview', label: 'Overview', icon: BarChart3 },
  { id: 'metrics', label: 'Metrics Analysis', icon: Activity },
  { id: 'logs', label: 'Log Analysis', icon: FileText },
  { id: 'anomalies', label: 'Anomaly Detection', icon: ShieldAlert },
  { id: 'agents', label: 'Agentic Pipeline', icon: Bot },
  { id: 'insights', label: 'AI Insights & Validation', icon: Sparkles },
]

export default function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [health, setHealth] = useState(null)
  const [overview, setOverview] = useState(null)
  const [evaluation, setEvaluation] = useState(null)
  const [allAnomalies, setAllAnomalies] = useState([])
  const [selectedAnomalyId, setSelectedAnomalyId] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState(null)

  const loadInitialData = async () => {
    try {
      const [h, ov, ev, an] = await Promise.all([
        api.health(),
        api.overview(),
        api.evaluation(),
        api.anomalies({ limit: 200 }),
      ])
      setHealth(h)
      setOverview(ov)
      setEvaluation(ev)
      setAllAnomalies(an.items || [])
      setError(null)
    } catch (e) {
      setError(e.message)
    }
  }

  useEffect(() => {
    loadInitialData()
  }, [])

  const handleRefresh = async () => {
    setRefreshing(true)
    try {
      await api.refreshPipeline()
      await loadInitialData()
    } catch (e) {
      setError(e.message)
    } finally {
      setRefreshing(false)
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Activity size={20} />
          </div>
          <div>
            <div className="brand-title">LogPulse</div>
            <div className="brand-subtitle">Incident Intelligence & Anomaly Detection · Milestone 2</div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Dashboard sections">
          {TABS.map((t) => {
            const Icon = t.icon
            return (
              <button
                key={t.id}
                className={`nav-tab ${activeTab === t.id ? 'active' : ''}`}
                onClick={() => setActiveTab(t.id)}
              >
                <Icon size={15} />
                {t.label}
              </button>
            )
          })}
        </nav>

        <div className="topbar-actions">
          <span className="status-pill">
            <span className={`dot ${health?.llm_configured ? 'dot-green' : 'dot-amber'}`} />
            {health?.llm_configured ? 'Groq LLM + Fallback' : 'Deterministic AI'}
          </span>
          <button className="btn" onClick={handleRefresh} disabled={refreshing}>
            <RefreshCw size={14} className={refreshing ? 'spin' : ''} />
            {refreshing ? 'Running...' : 'Re-run Detection'}
          </button>
        </div>
      </header>

      <main className="main-content">
        {error && (
          <div className="notice-banner" style={{ borderColor: '#ef4444', color: '#fecaca' }}>
            Backend error: {error}
          </div>
        )}

        {activeTab === 'overview' && (
          <OverviewTab overview={overview} onSelectAnomaly={setSelectedAnomalyId} />
        )}
        {activeTab === 'metrics' && (
          <MetricsTab onSelectAnomaly={setSelectedAnomalyId} />
        )}
        {activeTab === 'logs' && (
          <LogsTab onSelectAnomaly={setSelectedAnomalyId} />
        )}
        {activeTab === 'anomalies' && (
          <AnomaliesTab onSelectAnomaly={setSelectedAnomalyId} />
        )}
        {activeTab === 'agents' && (
          <AgentsTab onSelectAnomaly={setSelectedAnomalyId} />
        )}
        {activeTab === 'insights' && (
          <InsightsTab
            anomalies={allAnomalies}
            evaluation={evaluation}
            llmConfigured={Boolean(health?.llm_configured)}
            onSelectAnomaly={setSelectedAnomalyId}
          />
        )}
      </main>

      <AnomalyDrawer
        anomalyId={selectedAnomalyId}
        onClose={() => setSelectedAnomalyId(null)}
      />
    </div>
  )
}
