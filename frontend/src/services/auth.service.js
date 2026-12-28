import api from './api.js';
import { setTokens, setUser, clearTokens, getRefreshToken } from '../utils/storage.js';

const authService = {
  async login(username, password) {
    const res = await api.post('/auth/login', { username, password }, { noAuth: true });
    const { access_token, refresh_token, user } = res.data;
    setTokens({ accessToken: access_token, refreshToken: refresh_token });
    setUser(user);
    return res.data;
  },

  async logout() {
    try {
      const refreshToken = getRefreshToken();
      await api.post('/auth/logout', { refresh_token: refreshToken });
    } finally {
      clearTokens();
    }
  },

  getMe() {
    return api.get('/auth/me');
  },

  changePassword(oldPassword, newPassword) {
    return api.put('/auth/change-password', {
      old_password: oldPassword,
      new_password: newPassword,
    });
  },
};

export default authService;
