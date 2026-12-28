import api from './api.js';

const authUserService = {
  getList(params)  { return api.get('/auth-users', params); },
  getOne(id)       { return api.get(`/auth-users/${id}`); },
  create(data)     { return api.post('/auth-users', data); },
  update(id, data) { return api.put(`/auth-users/${id}`, data); },
  delete(id)       { return api.delete(`/auth-users/${id}`); },
};

export default authUserService;
