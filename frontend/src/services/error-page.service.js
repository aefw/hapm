import api from './api.js';

export const getErrorPages   = ()           => api.get('/error-pages');
export const updateErrorPage = (code, data) => api.put(`/error-pages/${code}`, data);
export const getFeatureFlag  = ()           => api.get('/settings/features/error-pages');
export const setFeatureFlag  = (enabled)    => api.put('/settings/features/error-pages', { enabled });
