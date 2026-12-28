import config from '../config.js';
import { getApiUrl, getAccessToken, getRefreshToken, setTokens, clearTokens } from '../utils/storage.js';

const getBaseUrl = () => getApiUrl() || config.api_url;

let isRefreshing = false;
let refreshQueue = [];

async function doRefresh() {
  const refreshToken = getRefreshToken();
  if (!refreshToken) throw new Error('No refresh token');

  let res;
  try {
    res = await fetch(`${getBaseUrl()}/auth/refresh`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify({ refresh_token: refreshToken }),
    });
  } catch (err) {
    clearTokens();
    window.$app?.emit?.('hapm:auth:changed');
    window.$app?.views?.main?.router?.navigate('/login', { clearPreviousHistory: true, reloadAll: true });
    throw err;
  }

  if (!res.ok) {
    clearTokens();
    window.$app?.views?.main?.router?.navigate('/login', { clearPreviousHistory: true, reloadAll: true });
    throw new Error('Token refresh gagal, silakan login ulang');
  }

  const json = await res.json();
  const newToken = json.data?.access_token;
  setTokens({ accessToken: newToken });
  return newToken;
}

async function request(method, path, options = {}) {
  const { body, params, noAuth = false } = options;

  let url = `${getBaseUrl()}${path}`;
  if (params) {
    const qs = new URLSearchParams(
      Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''))
    ).toString();
    if (qs) url += `?${qs}`;
  }

  const buildHeaders = (token) => {
    const h = { 'Content-Type': 'application/json' };
    if (!noAuth && token) h['Authorization'] = `Bearer ${token}`;
    return h;
  };

  const doFetch = (token) =>
    fetch(url, {
      method : method,
      headers: buildHeaders(token),
      body   : body !== undefined ? JSON.stringify(body) : undefined,
    });

  let res;
  try {
    res = await doFetch(getAccessToken());
  } catch (err) {
    // Network error: backend tidak dapat dijangkau (connection refused / offline)
    if (err instanceof TypeError) {
      clearTokens();
      window.$app?.emit?.('hapm:auth:changed');
      window.$app?.views?.main?.router?.navigate('/login', { clearPreviousHistory: true, reloadAll: true });
    }
    throw err;
  }

  // Auto-refresh on 401
  if (res.status === 401 && !noAuth) {
    if (isRefreshing) {
      await new Promise((resolve, reject) => refreshQueue.push({ resolve, reject }));
      res = await doFetch(getAccessToken());
    } else {
      isRefreshing = true;
      try {
        const newToken = await doRefresh();
        refreshQueue.forEach(({ resolve }) => resolve(newToken));
        refreshQueue = [];
        res = await doFetch(newToken);
      } catch (err) {
        refreshQueue.forEach(({ reject }) => reject(err));
        refreshQueue = [];
        throw err;
      } finally {
        isRefreshing = false;
      }
    }
  }

  const json = await res.json().catch(() => ({}));

  if (!res.ok) {
    const err = new Error(json.message || `Request gagal (${res.status})`);
    err.code = res.status;
    err.data = json;
    throw err;
  }

  return json;
}

const api = {
  get   : (path, params)          => request('GET',    path, { params }),
  post  : (path, body, opts = {}) => request('POST',   path, { body, ...opts }),
  put   : (path, body)            => request('PUT',    path, { body }),
  delete: (path)                  => request('DELETE', path),
};

export default api;
