import api from './api.js';

const domainService = {
  getList(params)  { return api.get('/domains', params); },
  getOne(id)       { return api.get(`/domains/${id}`); },
  create(data)     { return api.post('/domains', data); },
  update(id, data) { return api.put(`/domains/${id}`, data); },
  delete(id)       { return api.delete(`/domains/${id}`); },
};

export default domainService;
