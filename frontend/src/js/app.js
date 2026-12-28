import $ from 'dom7';
import Framework7, { getDevice } from 'framework7/bundle';

// Import F7 Styles
import 'framework7/css/bundle';

// Import Icons and App Custom Styles
import '../css/icons.css';
import '../plugins/uikit3.css';
import '../plugins/aefw.css';
import '../plugins/aefw-custom.css';
import '../css/app.css';

// Import Capacitor APIs
import capacitorApp from './capacitor-app.js';
// Import Routes
import routes from './routes.js';
// Import Store
import store from './store.js';

// Import main app component
import App from '../app.f7';

var device = getDevice();

var app = new Framework7({
  popup: {
    closeOnEscape: true,
  },
  sheet: {
    closeOnEscape: true,
  },
  actions: {
    closeOnEscape: true,
  },

  name    : 'HAProxy Manager',
  theme   : 'md',
  el      : '#app',
  component: App,
  store   : store,
  routes  : routes,

  // Register service worker (only on production build)
  serviceWorker: process.env.NODE_ENV === 'production' ? {
    path: '/service-worker.js',
  } : {},

  // Input settings
  input: {
    scrollIntoViewOnFocus  : device.capacitor,
    scrollIntoViewCentered : device.capacitor,
  },

  // Capacitor Statusbar settings
  statusbar: {
    iosOverlaysWebView    : true,
    androidOverlaysWebView: false,
  },

  // Sidebar panel — always visible on desktop ≥1024px
  panel: {
    visibleBreakpoint: 1024,
    swipe: true,
    swipeActiveArea: 30,
  },

  on: {
    init() {
      var f7 = this;
      if (f7.device.capacitor) {
        capacitorApp.init(f7);
      }
    },
  },
});

window.$app = app;
window.$    = $;
