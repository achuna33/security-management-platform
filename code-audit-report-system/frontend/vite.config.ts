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
        manualChunks(id) {
          if (!id.includes('node_modules')) {
            return;
          }

          if (matchesAny(id, [
            '/react/',
            '/react-dom/',
            '/react-router/',
            '/react-router-dom/',
            '/scheduler/',
          ])) {
            return 'react-vendor';
          }

          if (matchesAny(id, [
            '/@ant-design/icons/',
            '/@ant-design/icons-svg/',
          ])) {
            return 'antd-icons-vendor';
          }

          if (matchesAny(id, [
            '/recharts/',
            '/victory-vendor/',
            '/d3-',
            '/internmap/',
          ])) {
            return 'charts-vendor';
          }

          if (matchesAny(id, [
            '/@codemirror/',
            '/codemirror/',
          ])) {
            return 'codemirror-vendor';
          }

          if (matchesAny(id, [
            '/react-markdown/',
            '/remark-',
            '/rehype-',
            '/micromark',
            '/mdast-',
            '/hast-',
            '/unist-',
            '/vfile',
            '/bail/',
            '/decode-named-character-reference/',
            '/character-entities',
            '/property-information/',
            '/space-separated-tokens/',
            '/comma-separated-tokens/',
          ])) {
            return 'markdown-render-vendor';
          }

          if (matchesAny(id, [
            '/@uiw/',
          ])) {
            return 'md-editor-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/table/',
            '/antd/es/pagination/',
            '/rc-table/',
            '/rc-pagination/',
            '/rc-virtual-list/',
            '/@rc-component/table/',
          ])) {
            return 'antd-table-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/form/',
            '/antd/es/modal/',
            '/antd/es/upload/',
            '/antd/es/drawer/',
            '/rc-field-form/',
            '/rc-dialog/',
            '/rc-upload/',
            '/rc-motion/',
          ])) {
            return 'antd-form-modal-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/date-picker/',
            '/antd/es/calendar/',
            '/antd/es/time-picker/',
            '/rc-picker/',
            '/dayjs/',
          ])) {
            return 'antd-date-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/select/',
            '/antd/es/tree/',
            '/antd/es/tree-select/',
            '/antd/es/cascader/',
            '/antd/es/menu/',
            '/rc-select/',
            '/rc-tree/',
            '/rc-tree-select/',
            '/rc-cascader/',
            '/rc-menu/',
            '/rc-overflow/',
          ])) {
            return 'antd-select-tree-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/config-provider/',
            '/antd/es/theme/',
            '/antd/es/app/',
            '/antd/es/layout/',
            '/antd/es/typography/',
            '/antd/es/card/',
            '/antd/es/space/',
            '/antd/es/grid/',
            '/antd/es/divider/',
          ])) {
            return 'antd-shell-vendor';
          }

          if (matchesAny(id, [
            '/antd/es/button/',
            '/antd/es/input/',
            '/antd/es/checkbox/',
            '/antd/es/tabs/',
            '/antd/es/badge/',
            '/antd/es/tag/',
            '/antd/es/avatar/',
            '/antd/es/image/',
            '/antd/es/list/',
            '/antd/es/descriptions/',
            '/antd/es/timeline/',
            '/antd/es/collapse/',
            '/antd/es/empty/',
            '/antd/es/result/',
            '/antd/es/alert/',
            '/antd/es/spin/',
            '/antd/es/dropdown/',
            '/antd/es/tooltip/',
            '/antd/es/popconfirm/',
            '/rc-trigger/',
            '/rc-tooltip/',
            '/rc-dropdown/',
            '/rc-collapse/',
            '/rc-image/',
            '/rc-textarea/',
            '/@rc-component/trigger/',
            '/@rc-component/portal/',
          ])) {
            return 'antd-basic-vendor';
          }

          if (matchesAny(id, [
            '/antd/',
            '/@ant-design/',
            '/@rc-component/',
            '/rc-',
          ])) {
            return 'antd-core-vendor';
          }
        },
      },
    },
    chunkSizeWarningLimit: 800,
  },
});
