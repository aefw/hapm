import path from 'path';
import framework7 from 'rollup-plugin-framework7';
import mkcert from 'vite-plugin-mkcert';

const SRC_DIR    = path.resolve(__dirname, './src');
const PUBLIC_DIR = path.resolve(__dirname, './public');
const BUILD_DIR  = path.resolve(__dirname, './www');

export default async () => {
  return {
    plugins: [
      framework7({ emitCss: false }),
      process.env.HTTPS === 'true' && mkcert(),
    ],
    root     : SRC_DIR,
    base     : '',
    publicDir: PUBLIC_DIR,
    build: {
      outDir            : BUILD_DIR,
      assetsInlineLimit : 0,
      emptyOutDir       : true,
      chunkSizeWarningLimit: 3100,
      rollupOptions: {
        treeshake: false,
      },
    },
    resolve: {
      alias: {
        '@': SRC_DIR,
      },
    },
    server: {
      host: true,
      port: 3000,
      https: process.env.HTTPS === 'true',
      historyApiFallback: true,
      proxy: {
        '/api': {
          target     : 'http://localhost:8282',
          changeOrigin: true,
        },
      },
    },
    esbuild: {
      jsxFactory : '$jsx',
      jsxFragment: '"Fragment"',
    },
  };
};
