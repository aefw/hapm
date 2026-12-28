import api from './api.js';

const tcpService = {
  getList(params)  { return api.get('/services', params); },
  getOne(id)       { return api.get(`/services/${id}`); },
  create(data)     { return api.post('/services', data); },
  update(id, data) { return api.put(`/services/${id}`, data); },
  delete(id)       { return api.delete(`/services/${id}`); },
};

export default tcpService;
