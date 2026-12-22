/// <reference types="vitest" />
import { readFileSync } from 'node:fs'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// 「关于」页的前端版本号来自 package.json，构建时间在打包时固化
const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf-8')) as { version: string }

// /api 代理目标可切换（默认单体 8082；调试 scan-orchestrator 时设 VITE_API_TARGET=http://127.0.0.1:8090）。
// 优先级：进程环境变量 > .env.local（loadEnv 读取）——防止裸重启 dev server 时丢失代理目标。
export default defineConfig(({ mode }) => {
  const fileEnv = loadEnv(mode, process.cwd(), '')
  const envValue = (key: string): string | undefined =>
    process.env[key] || fileEnv[key] || undefined

  const vulnOpsAppTarget = envValue('VITE_VULN_OPS_APP_URL') || 'http://127.0.0.1:3000'
  const vulnOpsApiTarget = envValue('VITE_VULN_OPS_API_URL') || 'http://127.0.0.1:8881'
  const apiTarget = envValue('VITE_API_TARGET') || 'http://127.0.0.1:8082'

  return {
    // https://vite.dev/config/
    plugins: [react()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
    __APP_BUILD_TIME__: JSON.stringify(new Date().toISOString()),
  },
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
          // 后端重启/僵死时 keep-alive 套接字失效，若无 error 处理请求会被静默吞掉
          // （页面表现为「点了没反应」，SSE 挂死无任何后端日志）。这里立即回 502，
          // 让前端拿到明确失败：EventSource 即刻 error → 可见错误提示/重试，而非无限等待。
          proxy.on('error', (err, req, res) => {
            const code = (err as NodeJS.ErrnoException).code
            console.error(`[vite proxy] ${req?.method} ${req?.url} 代理失败: ${code || ''} ${err.message}`)
            const r = res as import('http').ServerResponse | undefined
            if (r && typeof r.writeHead === 'function' && !r.headersSent) {
              r.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' })
              r.end(JSON.stringify({
                message: `代理目标不可达（后端可能正在重启）: ${code || err.message}`,
              }))
            } else if (r && typeof r.destroy === 'function') {
              r.destroy()
            }
          })
        },
      },
      '/vuln-ops-app': {
        target: vulnOpsAppTarget,
        changeOrigin: true,
        // 子系统 dev/prod 统一 base=/vuln-ops-app/（见 report-system vite.config），
        // 前缀原样透传。此前剥离前缀 + 子系统 dev base='/' 时，HTML 内根相对资产
        // 路径会从主系统 dev server 解析，iframe 启动的是主系统 SPA 并跳回 '/'（I1）。
      },
      '/vuln-ops-api': {
        target: vulnOpsApiTarget,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/vuln-ops-api/, '/api'),
      },
    },
  },
  // vitest：jsdom 环境 + jest-dom 匹配器（npm run test）。
  // 只收 *.test.ts/tsx——src/utils 下存量 *.test.mjs 是 node:test 风格（node --test 跑），不归 vitest。
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: './src/test/setup.ts',
    include: ['src/**/*.test.{ts,tsx}'],
  },
  }
})
