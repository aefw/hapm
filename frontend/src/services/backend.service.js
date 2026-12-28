import api from './api.js';

const backendService = {
  getList(params)  { return api.get('/backends', params); },
  getOne(id)       { return api.get(`/backends/${id}`); },
  create(data)     { return api.post('/backends', data); },
  update(id, data) { return api.put(`/backends/${id}`, data); },
  delete(id)       { return api.delete(`/backends/${id}`); },
};

export default backendService;
