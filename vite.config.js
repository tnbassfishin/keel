import { defineConfig } from 'vite';

export default defineConfig({
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/watchtower-api': {
        target: 'http://127.0.0.1:8787',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/watchtower-api/, ''),
      },
    },
  },
  optimizeDeps: {
    exclude: ['@secondts/bark'],
  },
  assetsInclude: ['**/*.wasm'],
});
