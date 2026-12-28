import api from './api.js';

const monitoringService = {
  getStats(nodeId)          { return api.get(`/nodes/${nodeId}/stats`); },
  getFrontendStats(nodeId)  { return api.get(`/nodes/${nodeId}/stats/frontends`); },
  getBackendStats(nodeId)   { return api.get(`/nodes/${nodeId}/stats/backends`); },
};

export default monitoringService;
