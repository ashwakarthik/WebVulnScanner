import { useState } from 'react'
import { registerTarget } from '../api/targets'

const GENERIC_ERROR = 'Registration could not be completed. Check the target URL and try again.'

export function TargetRegistrationForm() {
  const [targetUrl, setTargetUrl] = useState('')
  const [token, setToken] = useState('')
  const [acknowledged, setAcknowledged] = useState(false)
  const [status, setStatus] = useState('idle')
  const [message, setMessage] = useState('')
  const [canonicalOrigin, setCanonicalOrigin] = useState('')

  const isSubmitting = status === 'submitting'
  const canSubmit = targetUrl.trim() !== '' && token.trim() !== '' && acknowledged && !isSubmitting

  function clearFeedback() {
    if (status === 'success' || status === 'error') {
      setStatus('idle')
      setMessage('')
      setCanonicalOrigin('')
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (!canSubmit) return

    setStatus('submitting')
    setMessage('')
    setCanonicalOrigin('')

    try {
      const registration = await registerTarget({
        targetUrl: targetUrl.trim(),
        authorizationConfirmed: acknowledged,
        token: token.trim(),
      })
      setStatus('success')
      setCanonicalOrigin(registration.canonical_origin)
      setToken('')
      setAcknowledged(false)
    } catch (error) {
      setStatus('error')
      setMessage(error instanceof Error ? error.message : GENERIC_ERROR)
    }
  }

  return (
    <section className="panel registration-panel" aria-labelledby="registration-heading">
      <p className="eyebrow">Local operator</p>
      <h2 id="registration-heading">Register an authorized target</h2>
      <p className="registration-lede">
        Registration records a canonical origin and your authorization self-attestation. It does not verify ownership and does not start a scan. The backend operator must enable local registration for this session.
      </p>

      <form className="registration-form" onSubmit={handleSubmit} aria-busy={isSubmitting}>
        <div className="field-row">
          <div className="field">
            <label htmlFor="target-url">Target URL</label>
            <input
              id="target-url"
              name="target-url"
              type="url"
              inputMode="url"
              placeholder="https://authorized-target.example"
              autoComplete="off"
              spellCheck={false}
              value={targetUrl}
              disabled={isSubmitting}
              onChange={(event) => {
                setTargetUrl(event.target.value)
                clearFeedback()
              }}
            />
            <p className="field-hint">Public HTTPS targets only. Local-lab mode stays disabled by default.</p>
          </div>

          <div className="field">
            <label htmlFor="registration-token">Session token</label>
            <input
              id="registration-token"
              name="registration-token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={token}
              disabled={isSubmitting}
              onChange={(event) => {
                setToken(event.target.value)
                clearFeedback()
              }}
            />
            <p className="field-hint">Held in this tab&apos;s memory only. Never saved or logged.</p>
          </div>
        </div>

        <label className="acknowledgement" htmlFor="authorization-acknowledgement">
          <input
            id="authorization-acknowledgement"
            name="authorization-acknowledgement"
            type="checkbox"
            checked={acknowledged}
            disabled={isSubmitting}
            onChange={(event) => {
              setAcknowledged(event.target.checked)
              clearFeedback()
            }}
          />
          <span>I confirm I have explicit written authorization to assess this target. I understand this acknowledgement is self-attestation, not verification of ownership.</span>
        </label>

        <div className="registration-actions">
          <button className="registration-submit" type="submit" disabled={!canSubmit}>
            {isSubmitting ? 'Registering…' : 'Register target'}
          </button>
          {status === 'error' && <p className="form-status form-status--error" role="alert">{message}</p>}
          {status === 'success' && (
            <p className="form-status form-status--success" role="status">
              Registered {canonicalOrigin}. Scanning remains unavailable.
            </p>
          )}
        </div>
      </form>
    </section>
  )
}
