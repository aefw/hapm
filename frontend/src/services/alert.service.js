import api from './api.js';

export const getAlerts = () => api.get('/alerts');
