import api from './api.js';

const replicationService = {
  getList()        { return api.get('/replication/targets'); },
  create(data)     { return api.post('/replication/targets', data); },
  update(id, data) { return api.put(`/replication/targets/${id}`, data); },
  delete(id)       { return api.delete(`/replication/targets/${id}`); },
  push(id)         { return api.post(`/replication/targets/${id}/push`); },
  getDrift()       { return api.get('/replication/drift'); },
};

export default replicationService;
