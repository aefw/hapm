module.exports = {
  globDirectory   : 'www/',
  globPatterns    : ['**/*.{html,js,css,png,svg,ico,json,webp,woff,woff2,ttf,eot}'],
  swDest          : 'www/service-worker.js',
  clientsClaim    : true,
  skipWaiting     : true,
  runtimeCaching  : [
    {
      urlPattern : /^\/api\//,
      handler    : 'NetworkOnly',
    },
    {
      urlPattern : /\.(js|css|woff2?)$/,
      handler    : 'StaleWhileRevalidate',
      options    : { cacheName: 'static-assets' },
    },
  ],
};
