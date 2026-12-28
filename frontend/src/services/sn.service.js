import api from './api.js';

export const snStatus   = ()     => api.get('/sn');
export const snActivate = (code) => api.post('/sn/activate', { code });
export const snRemove   = ()     => api.delete('/sn');
