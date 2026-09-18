import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const vulnOpsAppTarget = process.env.VITE_VULN_OPS_APP_URL || 'http://127.0.0.1:3000'
const vulnOpsApiTarget = process.env.VITE_VULN_OPS_API_URL || 'http://127.0.0.1:8881'
// /api 代理目标可切换（默认单体 8082；调试 scan-orchestrator 时设 VITE_API_TARGET=http://127.0.0.1:8090）
const apiTarget = process.env.VITE_API_TARGET || 'http://127.0.0.1:8082'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  optimizeDeps: {
    // 避免浏览器仍请求旧 hash 时出现 504 Outdated Optimize Dep
    include: ['reactflow', 'react', 'react-dom', 'antd'],
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom'],
          antd: ['antd', '@ant-design/icons'],
          reactflow: ['reactflow'],
          syntax: ['react-syntax-highlighter'],
        },
      },
    },
    chunkSizeWarningLimit: 1500,
  },
  server: {
    host: '0.0.0.0',
    fs: {
      allow: ['..'],
    },
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (proxyReq, req) => {
            const socket = req.socket as { remoteAddress?: string } | undefined
            const forwarded = req.headers['x-forwarded-for']
            const clientIp =
              (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : undefined) ||
              socket?.remoteAddress
            if (clientIp) {
              proxyReq.setHeader('X-Forwarded-For', clientIp)
              proxyReq.setHeader('X-Real-IP', clientIp)
            }
          })
        },
      },
      '/vuln-ops-app': {
        target: vulnOpsAppTarget,
        changeOrigin: true,
      },
      '/vuln-ops-api': {
        target: vulnOpsApiTarget,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/vuln-ops-api/, '/api'),
      },
    },
  },
})
