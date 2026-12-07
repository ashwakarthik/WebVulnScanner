import { API_BASE_URL } from './base'

const REJECTION_MESSAGES = {
  400: 'Explicit authorization acknowledgement is required.',
  403: 'Local registration is unavailable. The backend operator must enable it and provide a valid session token.',
  409: 'This origin is already registered.',
  422: 'Enter a valid target URL.',
}

const GENERIC_ERROR = 'Registration could not be completed. Check the target URL and try again.'
const NETWORK_ERROR = 'The local API could not be reached. Start the backend and try again.'

export async function registerTarget({ targetUrl, authorizationConfirmed, token }) {
  let response
  try {
    response = await fetch(`${API_BASE_URL}/api/targets/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Local-Registration-Token': token,
      },
      body: JSON.stringify({
        target_url: targetUrl,
        authorization_confirmed: authorizationConfirmed,
      }),
    })
  } catch {
    throw new Error(NETWORK_ERROR)
  }

  if (!response.ok) {
    throw new Error(REJECTION_MESSAGES[response.status] ?? GENERIC_ERROR)
  }

  return response.json()
}
