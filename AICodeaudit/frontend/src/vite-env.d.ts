/// <reference types="vite/client" />

// vite.config.ts 的 define 注入：前端版本号（package.json）与打包时间
declare const __APP_VERSION__: string;
declare const __APP_BUILD_TIME__: string;

declare module '*.md?raw' {
  const content: string;
  export default content;
}
