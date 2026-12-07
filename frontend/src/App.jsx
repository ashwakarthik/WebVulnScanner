import { useEffect, useState } from 'react'
import { getHealth } from './api/health'
import { HealthPanel } from './components/HealthPanel'
import { TargetRegistrationForm } from './components/TargetRegistrationForm'
import './styles/dashboard.css'

function App() {
  const [health, setHealth] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let active = true
    getHealth()
      .then((data) => active && setHealth(data))
      .catch(() => active && setError('The local API could not be reached. Start the backend and try again.'))
      .finally(() => active && setLoading(false))
    return () => { active = false }
  }, [])

  return (
    <main className="shell">
      <nav className="topbar" aria-label="Primary">
        <a className="brand" href="#top"><span className="brand-mark">⌁</span> WebVulnScanner</a>
        <span className="day-label">CAPSTONE · PHASE 5</span>
      </nav>

      <section className="hero" id="top">
        <p className="eyebrow">Authorized security assessment platform</p>
        <h1>Visibility begins with<br /><span>responsible testing.</span></h1>
        <p className="hero-copy">A secure foundation for approved website assessments. Target registration is available to the local operator; scanning remains intentionally unavailable.</p>
      </section>

      <HealthPanel health={health} error={error} loading={loading} />

      <TargetRegistrationForm />

      <section className="dashboard-grid" aria-label="Scanner dashboard preview">
        <article className="panel scan-panel">
          <p className="eyebrow">Assessment workspace</p>
          <h2>New assessment</h2>
          <div className="disabled-input">https://authorized-target.example</div>
          <button type="button" disabled>Scanning unlocks after safety review</button>
          <p className="helper">Authorization acknowledgement, DNS validation, redirect validation, rate controls, and SSRF protections will be required before any future request.</p>
        </article>
        <article className="panel safeguards-panel">
          <p className="eyebrow">Foundation safeguards</p>
          <ul>
            <li><span>01</span> Public-target policy by default</li>
            <li><span>02</span> Local lab mode disabled</li>
            <li><span>03</span> No scanning or payload execution</li>
          </ul>
        </article>
      </section>
    </main>
  )
}

export default App
