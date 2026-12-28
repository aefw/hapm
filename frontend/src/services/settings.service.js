import api from './api.js';

const settingsService = {
  // Cloudflare
  setCloudflareToken(apiToken) {
    return api.put('/settings/cloudflare', { api_token: apiToken });
  },
  testCloudflare()   { return api.post('/settings/cloudflare/test'); },
  getZones(token)    { return api.get('/settings/cloudflare/zones', token ? { api_token: token } : undefined); },

  // ACME
  setACME(email, staging) {
    return api.put('/settings/acme', { email, staging });
  },
  getACME()          { return api.get('/settings/acme'); },

  // CMC
  setCMC(challengeAddr) {
    return api.put('/settings/cmc', { challenge_addr: challengeAddr });
  },
  getCMC()           { return api.get('/settings/cmc'); },
};

export default settingsService;
