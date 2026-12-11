import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Served by airlock-relay's internal listener under /ui/.
// `npm run dev` proxies the API to a local relay on :9090.
export default defineConfig({
  base: '/ui/',
  plugins: [react()],
  server: {
    proxy: { '/api': 'http://127.0.0.1:9090' },
  },
  build: { outDir: 'dist', sourcemap: false },
});
