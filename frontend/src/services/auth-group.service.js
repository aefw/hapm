import api from './api.js';

const authGroupService = {
  getList(params)          { return api.get('/auth-groups', params); },
  getOne(id)               { return api.get(`/auth-groups/${id}`); },
  create(data)             { return api.post('/auth-groups', data); },
  update(id, data)         { return api.put(`/auth-groups/${id}`, data); },
  delete(id)               { return api.delete(`/auth-groups/${id}`); },
  getMembers(id)           { return api.get(`/auth-groups/${id}/members`); },
  addMember(id, userId)    { return api.post(`/auth-groups/${id}/members`, { id_auth_users: userId }); },
  removeMember(id, userId) { return api.delete(`/auth-groups/${id}/members/${userId}`); },
};

export default authGroupService;
