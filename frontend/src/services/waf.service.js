import api from './api.js';

// WAF Rules
export const getWAFRules   = ()           => api.get('/waf/rules');
export const createWAFRule = (data)       => api.post('/waf/rules', data);
export const updateWAFRule = (id, data)   => api.put(`/waf/rules/${id}`, data);
export const deleteWAFRule = (id)         => api.delete(`/waf/rules/${id}`);

// Feature toggle
export const getWAFFeature = ()           => api.get('/settings/features/waf');
export const setWAFFeature = (enabled)    => api.put('/settings/features/waf', { enabled });

// Blacklist
export const getWAFBlacklist   = ()       => api.get('/waf/blacklist');
export const createBlacklist   = (data)   => api.post('/waf/blacklist', data);
export const deleteBlacklist   = (id)     => api.delete(`/waf/blacklist/${id}`);

// Whitelist
export const getWAFWhitelist   = ()       => api.get('/waf/whitelist');
export const createWhitelist   = (data)   => api.post('/waf/whitelist', data);
export const deleteWhitelist   = (id)     => api.delete(`/waf/whitelist/${id}`);

// Rate Limits
export const getWAFRateLimits  = ()       => api.get('/waf/rate-limits');
export const createRateLimit   = (data)   => api.post('/waf/rate-limits', data);
export const updateRateLimit   = (id, d)  => api.put(`/waf/rate-limits/${id}`, d);
export const deleteRateLimit   = (id)     => api.delete(`/waf/rate-limits/${id}`);

// CORS
export const getWAFCORS        = ()       => api.get('/waf/cors');
export const createCORSRule    = (data)   => api.post('/waf/cors', data);
export const updateCORSRule    = (id, d)  => api.put(`/waf/cors/${id}`, d);
export const deleteCORSRule    = (id)     => api.delete(`/waf/cors/${id}`);
