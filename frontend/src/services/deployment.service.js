import api from './api.js';

const deploymentService = {
  // Deploy
  deploy(nodeId, comment)          { return api.post(`/nodes/${nodeId}/deploy`, { comment: comment || '' }); },
  getStatus(deploymentId)          { return api.get(`/deployments/${deploymentId}`); },
  getHistory(nodeId)               { return api.get(`/nodes/${nodeId}/deployments`); },

  // Config preview + validate
  getConfig(nodeId)                { return api.get(`/nodes/${nodeId}/config`); },
  validateConfig(nodeId)           { return api.post(`/nodes/${nodeId}/config/validate`); },

  // Revisions
  getRevisions(nodeId)             { return api.get(`/nodes/${nodeId}/revisions`); },
  getRevision(nodeId, rev)         { return api.get(`/nodes/${nodeId}/revisions/${rev}`); },
  getRevisionDiff(nodeId, rev)     { return api.get(`/nodes/${nodeId}/revisions/${rev}/diff`); },
  restoreRevision(nodeId, rev)     { return api.post(`/nodes/${nodeId}/revisions/${rev}/restore`); },
};

export default deploymentService;
