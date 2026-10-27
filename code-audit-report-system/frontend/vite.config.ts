import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// https://vitejs.dev/config/
export default defineConfig(({ command }) => ({
  plugins: [react()],
  // 统一 base：dev 与生产一致，均为 /vuln-ops-app/。
  // 历史 BUG（I1）：dev serve 用 '/' 时，经主系统 /vuln-ops-app 代理取回的 HTML
  // 里资产路径是根相对（/src/main.tsx 等），浏览器会从主系统 dev server（5173）
  // 加载到主应用的模块——iframe 里启动的是主系统 SPA 并整页跳回 '/'，形成
  // 「应用嵌应用」。dev 与生产共用 /vuln-ops-app/ 前缀后资产路径天然落在代理
  // 规则内，模块解析回本服务。standalone 开发访问地址相应变为
  // http://localhost:3000/vuln-ops-app/。
  base: '/vuln-ops-app/',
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
