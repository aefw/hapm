import { createStore } from 'framework7/bundle';
import { getUser, getAccessToken } from '../utils/storage.js';

const store = createStore({
  state: {
    // Auth
    user       : getUser(),
    accessToken: getAccessToken(),

    // Nodes
    nodes      : [],
    nodeLoading: false,

    // Backends
    backends      : [],
    backendLoading: false,

    // Domains
    domains      : [],
    domainLoading: false,

    // SSL
    sslCerts  : [],
    sslLoading: false,

    // Deployments
    deployments      : [],
    deploymentLoading: false,

    // Replications
    replications      : [],
    replicationLoading: false,

    // App
    globalLoading: false,
  },

  getters: {
    isAuthenticated: ({ state }) => !!(state.user && state.accessToken),
    currentUser    : ({ state }) => state.user || {},
    userRole       : ({ state }) => state.user?.role || 'viewer',
    canOperate     : ({ state }) => ['superadmin','admin','operator'].includes(state.user?.role),
    canAdmin       : ({ state }) => ['superadmin','admin'].includes(state.user?.role),
    isSuperAdmin   : ({ state }) => state.user?.role === 'superadmin',
  },

  actions: {
    // Auth
    setAuth: ({ state }, { user, accessToken }) => {
      state.user        = user;
      state.accessToken = accessToken;
    },
    clearAuth: ({ state }) => {
      state.user        = null;
      state.accessToken = null;
    },

    // Nodes
    setNodes      : ({ state }, list) => { state.nodes       = list; },
    setNodeLoading: ({ state }, v)    => { state.nodeLoading = v; },

    // Backends
    setBackends      : ({ state }, list) => { state.backends       = list; },
    setBackendLoading: ({ state }, v)    => { state.backendLoading = v; },

    // Domains
    setDomains      : ({ state }, list) => { state.domains       = list; },
    setDomainLoading: ({ state }, v)    => { state.domainLoading = v; },

    // SSL
    setSslCerts  : ({ state }, list) => { state.sslCerts   = list; },
    setSslLoading: ({ state }, v)    => { state.sslLoading = v; },

    // Deployments
    setDeployments      : ({ state }, list) => { state.deployments       = list; },
    setDeploymentLoading: ({ state }, v)    => { state.deploymentLoading = v; },

    // Replications
    setReplications      : ({ state }, list) => { state.replications       = list; },
    setReplicationLoading: ({ state }, v)    => { state.replicationLoading = v; },

    // Global loading
    setGlobalLoading: ({ state }, v) => { state.globalLoading = v; },
  },
});

export default store;
