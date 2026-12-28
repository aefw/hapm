import api from './api.js';
import { getApiUrl, getAccessToken } from '../utils/storage.js';
import config from '../config.js';

const certificateService = {
  getList(params)        { return api.get('/ssl/certificates', params); },
  getOne(uuid)           { return api.get(`/ssl/certificates/${uuid}`); },
  create(data)           { return api.post('/ssl/certificates', data); },
  update(uuid, data)     { return api.put(`/ssl/certificates/${uuid}`, data); },
  delete(uuid)           { return api.delete(`/ssl/certificates/${uuid}`); },

  issue(uuid)            { return api.post(`/ssl/certificates/${uuid}/issue`); },
  renew(uuid)            { return api.post(`/ssl/certificates/${uuid}/renew`); },
  revoke(uuid)           { return api.post(`/ssl/certificates/${uuid}/revoke`); },

  // nodeIds: number[] — kosong/null = deploy ke semua node
  deploy(uuid, nodeIds)  {
    return api.post(`/ssl/certificates/${uuid}/deploy`, { node_ids: nodeIds || [] });
  },

  listDeployments(uuid)  { return api.get(`/ssl/certificates/${uuid}/deployments`); },
  listJobs(uuid)         {
    return uuid
      ? api.get(`/ssl/certificates/${uuid}/jobs`)
      : api.get('/ssl/jobs');
  },
  getJob(jobUuid)        { return api.get(`/ssl/jobs/${jobUuid}`); },

  upload(data)           { return api.post('/ssl/upload', data); },

  // Download file certificate (requires auth) — semua 4 file
  async downloadFile(uuid, filename) {
    const baseUrl = getApiUrl() || config.api_url;
    const token = getAccessToken();
    const res = await fetch(`${baseUrl}/ssl/certificates/${uuid}/download/${filename}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      const json = await res.json().catch(() => ({}));
      throw new Error(json.message || `Download gagal (${res.status})`);
    }
    return res.blob();
  },

  // URL publik tanpa auth — hanya certificate.pem & chain.pem (untuk MikroTik/scheduler)
  publicFileUrl(uuid, filename) {
    const baseUrl = getApiUrl() || config.api_url;
    return `${baseUrl}/ssl/public/${uuid}/${filename}`;
  },
};

export default certificateService;
