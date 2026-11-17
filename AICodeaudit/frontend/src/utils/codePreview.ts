/** 预览白名单与语法高亮共用映射，避免新增语言只更新其中一处。 */
const PREVIEW_LANGUAGES: Readonly<Record<string, string>> = {
  java: 'java',
  class: 'java',
  go: 'go',
  php: 'php',
  js: 'javascript',
  jsx: 'jsx',
  mjs: 'javascript',
  cjs: 'javascript',
  ts: 'typescript',
  tsx: 'tsx',
  cs: 'csharp',
  py: 'python',
  c: 'c',
  h: 'c',
  cc: 'cpp',
  cpp: 'cpp',
  cxx: 'cpp',
  hpp: 'cpp',
  hh: 'cpp',
  hxx: 'cpp',
  tmpl: 'go',
  xml: 'xml',
  properties: 'properties',
  yml: 'yaml',
  yaml: 'yaml',
  json: 'json',
  md: 'markdown',
  txt: 'plaintext',
};

function previewLanguage(path: string): string | undefined {
  const baseName = path.toLowerCase().replace(/\\/g, '/').split('/').pop() ?? '';
  if (baseName === 'go.mod' || baseName === 'go.sum') return 'go';
  const dot = baseName.lastIndexOf('.');
  if (dot < 0) return undefined;
  const extension = baseName.slice(dot + 1);
  return Object.hasOwn(PREVIEW_LANGUAGES, extension) ? PREVIEW_LANGUAGES[extension] : undefined;
}

/** 仅开放已知文本源码及服务端反编译的 .class 文件。 */
export function isTextPreviewFile(path: string): boolean {
  return previewLanguage(path) !== undefined;
}

export function detectCodeLanguage(path: string): string {
  return previewLanguage(path) ?? 'plaintext';
}
