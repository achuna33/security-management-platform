import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// https://vitejs.dev/config/
export default defineConfig(({ command }) => ({
  plugins: [react()],
  // Standalone development runs at the root path; production is embedded
  // below /vuln-ops-app/ in the host application.
  base: command === 'serve' ? '/' : '/vuln-ops-app/',
  server: {
    host: '::',
    port: 3000,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8881',
        changeOrigin: true,
      },
    },
  },
  build: {
    rollupOptions: {
      output: {
        // Do not split node_modules across multiple named chunks.
        // Fine-grained splits (react/antd/charts/markdown) previously created
        // circular ESM imports between vendor chunks and blanked the UI with:
        // Cannot read properties of undefined (reading 'useLayoutEffect').
        // One vendor chunk keeps shared interop helpers inside a single module graph.
        manualChunks(id) {
          if (id.includes('node_modules')) {
            return 'vendor';
          }
        },
      },
    },
    chunkSizeWarningLimit: 800,
  },
}));
