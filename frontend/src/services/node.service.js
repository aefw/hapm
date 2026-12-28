import api from './api.js';

const nodeService = {
  getList(params)         { return api.get('/nodes', params); },
  getOne(id)              { return api.get(`/nodes/${id}`); },
  create(data)            { return api.post('/nodes', data); },
  update(id, data)        { return api.put(`/nodes/${id}`, data); },
  delete(id)              { return api.delete(`/nodes/${id}`); },
  testConnection(id)      { return api.post(`/nodes/${id}/test`); },
  provision(id)           { return api.post(`/nodes/${id}/provision`); },
};

export default nodeService;
