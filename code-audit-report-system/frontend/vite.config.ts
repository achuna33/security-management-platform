import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const matchesAny = (id: string, patterns: string[]) => patterns.some((pattern) => id.includes(pattern));

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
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
        // Keep vendor splits coarse. Fine-grained antd/rc chunking previously
        // created circular imports (react-vendor <-> antd-*), which breaks
        // production/preview with: Cannot read properties of undefined (reading 'createContext').
        manualChunks(id) {
          if (!id.includes('node_modules')) {
            return;
          }

          if (matchesAny(id, [
            '/node_modules/react/',
            '/node_modules/react-dom/',
            '/node_modules/react-router/',
            '/node_modules/react-router-dom/',
            '/node_modules/scheduler/',
          ])) {
            return 'react-vendor';
          }

          if (matchesAny(id, [
            '/node_modules/recharts/',
            '/node_modules/victory-vendor/',
            '/node_modules/d3-',
            '/node_modules/internmap/',
          ])) {
            return 'charts-vendor';
          }

          if (matchesAny(id, [
            '/node_modules/@codemirror/',
            '/node_modules/codemirror/',
          ])) {
            return 'codemirror-vendor';
          }

          if (matchesAny(id, [
            '/node_modules/@uiw/',
            '/node_modules/react-markdown/',
            '/node_modules/remark-',
            '/node_modules/rehype-',
            '/node_modules/micromark',
          ])) {
            return 'markdown-vendor';
          }

          if (matchesAny(id, [
            '/node_modules/antd/',
            '/node_modules/@ant-design/',
            '/node_modules/@rc-component/',
            '/node_modules/rc-',
            '/node_modules/dayjs/',
          ])) {
            return 'antd-vendor';
          }
        },
      },
    },
    chunkSizeWarningLimit: 800,
  },
});
