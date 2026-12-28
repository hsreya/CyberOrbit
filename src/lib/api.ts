const TOKEN_KEY = 'cyberorbit-access-token';
export const ACCESS_REQUIRED_EVENT = 'cyberorbit:access-required';
export const TOKEN_SAVED_EVENT = 'cyberorbit:token-saved';

/** Kept for this browser tab only. Never bundled, never written to localStorage. */
export function saveAccessToken(token: string) {
  sessionStorage.setItem(TOKEN_KEY, token.trim());
  window.dispatchEvent(new Event(TOKEN_SAVED_EVENT));
}

/** Opens the token dialog. */
export function requestAccessToken() {
  window.dispatchEvent(
    new CustomEvent(ACCESS_REQUIRED_EVENT, { detail: { code: 'UNAUTHORIZED', error: '' } })
  );
}

export function hasAccessToken(): boolean {
  return Boolean(sessionStorage.getItem(TOKEN_KEY));
}

/** Forgets a token the server refused, so pages that refresh by themselves do not keep sending it. */
function forgetToken(refused: string | null) {
  if (refused && sessionStorage.getItem(TOKEN_KEY) === refused) sessionStorage.removeItem(TOKEN_KEY);
}

/** GET with the access token. Never opens the token dialog, because it runs without a click. */
export async function apiGet(path: string): Promise<Response> {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const res = await fetch(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (res.status === 401) forgetToken(token);
  return res;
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
  if (res.status === 401) forgetToken(token);
  if (res.status === 401 || res.status === 503) {
    const data = await res.clone().json().catch(() => null);
    if (data?.code === 'UNAUTHORIZED' || data?.code === 'API_TOKEN_NOT_CONFIGURED') {
      window.dispatchEvent(new CustomEvent(ACCESS_REQUIRED_EVENT, { detail: data }));
    }
  }
  return res;
}
