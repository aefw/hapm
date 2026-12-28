import api from './api.js';

const userService = {
  getList(params)       { return api.get('/users', params); },
  getOne(id)            { return api.get(`/users/${id}`); },
  create(data)          { return api.post('/users', data); },
  update(id, data)      { return api.put(`/users/${id}`, data); },
  delete(id)            { return api.delete(`/users/${id}`); },
  lock(id)              { return api.put(`/users/${id}/lock`); },
  unlock(id)            { return api.put(`/users/${id}/unlock`); },
};

export default userService;
