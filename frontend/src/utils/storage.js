const KEY_ACCESS  = 'hapm_access_token';
const KEY_REFRESH = 'hapm_refresh_token';
const KEY_USER    = 'hapm_user';
const KEY_API_URL = 'hapm_api_url';

export function getAccessToken()  { return localStorage.getItem(KEY_ACCESS); }
export function getRefreshToken() { return localStorage.getItem(KEY_REFRESH); }

export function getApiUrl() { return localStorage.getItem(KEY_API_URL) || null; }
export function setApiUrl(url) {
  if (url && url.trim()) localStorage.setItem(KEY_API_URL, url.trim());
  else localStorage.removeItem(KEY_API_URL);
}

export function getUser() {
  try {
    const raw = localStorage.getItem(KEY_USER);
    return raw ? JSON.parse(raw) : null;
  } catch (e) {
    return null;
  }
}

export function setTokens({ accessToken, refreshToken }) {
  if (accessToken)  localStorage.setItem(KEY_ACCESS,  accessToken);
  if (refreshToken) localStorage.setItem(KEY_REFRESH, refreshToken);
}

export function setUser(user) {
  localStorage.setItem(KEY_USER, JSON.stringify(user));
}

export function clearTokens() {
  localStorage.removeItem(KEY_ACCESS);
  localStorage.removeItem(KEY_REFRESH);
  localStorage.removeItem(KEY_USER);
}
