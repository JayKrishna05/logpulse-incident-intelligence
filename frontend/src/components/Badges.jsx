import React from 'react'

export function SeverityBadge({ severity }) {
  const cls =
    severity === 'Critical'
      ? 'badge-critical'
      : severity === 'High'
        ? 'badge-high'
        : severity === 'Medium'
          ? 'badge-medium'
          : 'badge-low'
  return <span className={`badge ${cls}`}>{severity}</span>
}

export function SignalBadge({ signalClass }) {
  if (signalClass === 'confirmed_labelled_disturbance') {
    return <span className="badge badge-critical">Labelled Disturbance</span>
  }
  if (signalClass === 'observed_anomaly') {
    return <span className="badge badge-purple">Observed Anomaly</span>
  }
  return <span className="badge badge-neutral">Warning Signal</span>
}

export function SourceBadge({ source }) {
  const labelMap = {
    openstack: 'OpenStack (infra_cloud)',
    apache: 'Apache (web_app)',
    openssh: 'OpenSSH (auth_security)',
  }
  return <span className="badge badge-neutral">{labelMap[source] || source}</span>
}

export function formatTs(iso) {
  if (!iso) return '—'
  return iso.replace('T', ' ').slice(0, 19)
}

export function formatShortTime(iso) {
  if (!iso) return ''
  return iso.slice(5, 16).replace('T', ' ')
}
