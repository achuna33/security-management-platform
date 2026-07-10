import ciIntegrationMd from '../../../docs/ci-integration.md?raw';
import ciApiReferenceMd from '../../../docs/api/ci-api-reference.md?raw';
import apiReadmeMd from '../../../docs/api/README.md?raw';
import restApiOverviewMd from '../../../docs/api/rest-api-overview.md?raw';
import authenticationMd from '../../../docs/api/authentication.md?raw';
import errorsMd from '../../../docs/api/errors-and-conventions.md?raw';

export type DocGroup = 'ci' | 'api';

export type DocSection = {
  id: string;
  title: string;
  description: string;
  group: DocGroup;
  markdown: string;
};

export const DOC_SECTIONS: DocSection[] = [
  {
    id: 'ci-integration',
    title: 'CI 集成指南',
    description: 'GitHub Actions / GitLab CI 接入流程、Secrets 与门禁示例',
    group: 'ci',
    markdown: ciIntegrationMd,
  },
  {
    id: 'ci-api-reference',
    title: 'CI API 参考',
    description: '扫描、门禁、导出、Webhook、CI Token 完整接口说明',
    group: 'ci',
    markdown: ciApiReferenceMd,
  },
  {
    id: 'api-readme',
    title: 'API 文档入口',
    description: 'REST / CI 接口文档地图与快速上手',
    group: 'api',
    markdown: apiReadmeMd,
  },
  {
    id: 'rest-api-overview',
    title: 'REST API 总览',
    description: '全平台 HTTP API 分组索引',
    group: 'api',
    markdown: restApiOverviewMd,
  },
  {
    id: 'authentication',
    title: '认证说明',
    description: 'JWT、CI Service Token 与 Scope 权限',
    group: 'api',
    markdown: authenticationMd,
  },
  {
    id: 'errors-and-conventions',
    title: '错误与约定',
    description: 'HTTP 语义、错误码与 Deprecated 接口',
    group: 'api',
    markdown: errorsMd,
  },
];

const SECTION_BY_ID = new Map(DOC_SECTIONS.map((s) => [s.id, s]));

/** 将 markdown 内相对链接映射到应用内文档路由 */
const FILENAME_TO_SECTION: Record<string, string> = {
  'ci-integration.md': 'ci-integration',
  'ci-api-reference.md': 'ci-api-reference',
  'README.md': 'api-readme',
  'rest-api-overview.md': 'rest-api-overview',
  'authentication.md': 'authentication',
  'errors-and-conventions.md': 'errors-and-conventions',
};

export function getDocSection(id: string | undefined): DocSection | undefined {
  if (!id) return undefined;
  return SECTION_BY_ID.get(id);
}

export function resolveDocLink(href: string | undefined): string | null {
  if (!href) return null;
  if (href.startsWith('http://') || href.startsWith('https://') || href.startsWith('#')) {
    return null;
  }
  const withoutHash = href.split('#')[0];
  const filename = withoutHash.split('/').pop() || '';
  return FILENAME_TO_SECTION[filename] ?? null;
}

export const DEFAULT_DOC_SECTION = 'ci-integration';
