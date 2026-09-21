import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter as Router } from 'react-router-dom';
import App from './App';
import './utils/axiosAuth';
import { installFetchLicenseGuard } from './utils/licenseGuard';
import './themes/global.css';
import './themes/workbench.css';
import { ThemeProvider } from './contexts/ThemeContext';
import { UiBrandingProvider } from './contexts/UiBrandingContext';
import AppThemeProviders from './components/AppThemeProviders';

installFetchLicenseGuard();

// 清理历史版本遗留的 Service Worker，避免它继续缓存旧入口和失效的哈希资源。
if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
  navigator.serviceWorker
    .getRegistrations()
    .then((registrations) => {
      registrations.forEach((registration) => {
        registration.unregister().catch(() => {});
      });
    })
    .catch(() => {});
}

// 部署新构建后，已打开的旧页面可能仍会请求已删除的懒加载 chunk。
// Vite 会触发 preloadError；每 10 秒最多自动刷新一次，避免持续白屏或刷新循环。
if (typeof window !== 'undefined') {
  window.addEventListener('vite:preloadError', (event) => {
    event.preventDefault();
    const reloadKey = 'vite-preload-error-reload-at';
    const lastReloadAt = Number(window.sessionStorage.getItem(reloadKey) || '0');
    const now = Date.now();
    if (!Number.isFinite(lastReloadAt) || now - lastReloadAt > 10_000) {
      window.sessionStorage.setItem(reloadKey, String(now));
      window.location.reload();
    }
  });
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ThemeProvider>
      <UiBrandingProvider>
        <AppThemeProviders>
          <Router>
            <App />
          </Router>
        </AppThemeProviders>
      </UiBrandingProvider>
    </ThemeProvider>
  </React.StrictMode>,
);
