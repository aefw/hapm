import api from './api.js';

const dashboardService = {
  getOverview()   { return api.get('/dashboard'); },
  getNodeStats()  { return api.get('/dashboard/nodes/stats'); },
};

export default dashboardService;
