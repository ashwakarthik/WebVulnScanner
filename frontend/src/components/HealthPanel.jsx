export function HealthPanel({ health, error, loading }) {
  const label = loading ? 'Checking API' : error ? 'API unavailable' : health?.status === 'ok' ? 'API online' : 'Waiting for API'
  const statusClass = error ? 'status--error' : health?.status === 'ok' ? 'status--success' : 'status--neutral'

  return (
    <section className="panel health-panel" aria-live="polite">
      <div>
        <p className="eyebrow">Service status</p>
        <h2>{label}</h2>
        <p>{error ?? (health ? `${health.service} is responding securely.` : 'Attempting a secure local connection.')}</p>
      </div>
      <span className={`status ${statusClass}`}>{loading ? '…' : health?.status ?? 'offline'}</span>
    </section>
  )
}
