import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter as Router } from 'react-router-dom';
import App from './App';
import './utils/axiosAuth';
import { installFetchLicenseGuard } from './utils/licenseGuard';
import './themes/global.css';
import { ThemeProvider } from './contexts/ThemeContext';
import { UiBrandingProvider } from './contexts/UiBrandingContext';
import AppThemeProviders from './components/AppThemeProviders';

installFetchLicenseGuard();

// 如果页面上曾经注册过旧的 Service Worker（例如 serwist/Workbox 预缓存），
// 可能会在每次刷新时继续尝试预缓存缺失资源并报 404。
// 这里仅在开发环境主动注销，避免控制页面继续发起预缓存请求。
if (import.meta.env.DEV && typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
  navigator.serviceWorker
    .getRegistrations()
    .then((registrations) => {
      registrations.forEach((registration) => {
        registration.unregister().catch(() => {});
      });
    })
    .catch(() => {});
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
