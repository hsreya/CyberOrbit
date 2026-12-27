const TOKEN_KEY = 'cyberorbit-access-token';
export const ACCESS_REQUIRED_EVENT = 'cyberorbit:access-required';

/** Kept for this browser tab only. Never bundled, never written to localStorage. */
export function saveAccessToken(token: string) {
  sessionStorage.setItem(TOKEN_KEY, token.trim());
}

/** POST with the analyst's access token. Asks for the token when the server refuses it. */
export async function apiPost(path: string, body?: unknown): Promise<Response> {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const res = await fetch(path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body ?? {}),
  });
  if (res.status === 401 || res.status === 503) {
    const data = await res.clone().json().catch(() => null);
    if (data?.code === 'UNAUTHORIZED' || data?.code === 'API_TOKEN_NOT_CONFIGURED') {
      window.dispatchEvent(new CustomEvent(ACCESS_REQUIRED_EVENT, { detail: data }));
    }
  }
  return res;
}
