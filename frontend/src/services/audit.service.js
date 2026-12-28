import api from './api.js';

const auditService = {
  getList(params) { return api.get('/audit', params); },
  getOne(id)      { return api.get(`/audit/${id}`); },
};

export default auditService;
