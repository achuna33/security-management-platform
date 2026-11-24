import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { clearAuditDetailCache } from '../utils/auditDetailCache';
import { get } from '../utils/api';
import type { HttpRequestRecord } from '../utils/httpRequestTemplate';
import HttpRequestTemplatePanel, { LazyHttpRequestTemplatePanel } from './HttpRequestTemplatePanel';

// 面板只用主题 token 取颜色；测试不挂 ThemeProvider，给一组最小桩值
vi.mock('../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({
    color: {
      border: { default: '#ddd' },
      bg: { surface: '#fff', muted: '#f5f5f5' },
      status: { warning: '#d48806' },
      primary: '#1677ff',
      text: { primary: '#222' },
    },
    code: { bg: '#0a0a0a' },
  }),
}));

vi.mock('../utils/api', () => ({ get: vi.fn() }));

const panel = () => screen.getByLabelText('漏洞 HTTP 请求');

/**
 * HTTP 请求面板：请求包按来源标注；没有请求包时先说原因，再用入口清单路由事实兜底——
 * 既无包也无路由事实时不再显示「方法 + 路径」双占位的空模板。
 */
describe('HttpRequestTemplatePanel', () => {
  afterEach(cleanup);

  it('没有请求包也没有路由事实：说明原因，不出占位模板与复制/下载', () => {
    render(<HttpRequestTemplatePanel record={{ id: 160266, httpRequestStatus: 'ABSENT_ONE_STAGE' }} />);

    expect(panel()).toHaveTextContent('未产出请求包：入口巡检一审确认为漏洞');
    expect(panel()).toHaveTextContent('没有请求包，也没有可用的入口路由证据');
    expect(panel()).toHaveTextContent('无请求包');
    expect(panel().textContent).not.toContain('{{method}}');
    expect(screen.queryByLabelText('HTTP 请求模板')).not.toBeInTheDocument();
    expect(screen.queryByText('复制请求')).not.toBeInTheDocument();
    expect(screen.queryByText('下载 .http')).not.toBeInTheDocument();
  });

  it('深审未过与不可绕过各自给出对应原因', () => {
    const { unmount } = render(<HttpRequestTemplatePanel record={{ id: 160317, httpRequestStatus: 'ABSENT_DEEP_FAILED' }} />);
    expect(panel()).toHaveTextContent('深审执行失败');
    unmount();
    render(<HttpRequestTemplatePanel record={{ id: 160319, httpRequestStatus: 'ABSENT_DEEP_NOT_BYPASSABLE' }} />);
    expect(panel()).toHaveTextContent('深审结论为「不可绕过」');
    cleanup();
    render(<HttpRequestTemplatePanel record={{ id: 160263, httpRequestStatus: 'ABSENT_MODEL_EMPTY' }} />);
    expect(panel()).toHaveTextContent('模型没有给出请求包');
  });

  it('旧数据未下发状态码时同样不出占位模板，只说明没有可用证据', () => {
    // 旧行只带一段形似请求的描述文本（不属于请求包/路由事实契约）：面板不得据此猜出请求模板
    const legacy = { id: 1, description: 'POST /admin' } satisfies HttpRequestRecord & { description: string };
    render(<HttpRequestTemplatePanel record={legacy} />);

    expect(panel()).toHaveTextContent('没有请求包，也没有可用的入口路由证据');
    expect(panel().textContent).not.toContain('{{');
    expect(panel().textContent).not.toContain('POST /admin');
  });

  it('有入口清单路由事实：给出未验证路由模板，并说明没有请求包的原因', () => {
    render(<HttpRequestTemplatePanel record={{
      id: 160274,
      httpRequestStatus: 'ABSENT_ONE_STAGE',
      routeEvidence: [{ routeUri: '/api/member/address/{id}', routeHttpMethod: 'DELETE', routeSource: 'entry-inventory' }],
    }} />);

    expect(panel()).toHaveTextContent('路由模板');
    expect(panel()).toHaveTextContent('未产出请求包：入口巡检一审确认为漏洞');
    expect(panel()).toHaveTextContent('下方是按入口清单路由生成的未验证模板');
    expect(screen.getByLabelText('HTTP 请求模板')).toHaveTextContent('DELETE /api/member/address/{{id}} HTTP/1.1');
    expect(screen.getByText('复制请求')).toBeInTheDocument();
  });

  it('巡检深审请求包：标注来源，并如实说明平台补全了哪些形态', () => {
    render(<HttpRequestTemplatePanel record={{
      id: 160264,
      httpRequestStatus: 'PACKET_PATROL_DEEP',
      httpRequests: [{
        raw: 'POST /api/admin/orders/close?id=1 HTTP/1.1\r\nHost: {{host}}\r\n\r\n',
        origin: 'patrol-deep', normalized: ['version', 'host'],
      }],
    }} />);

    expect(panel()).toHaveTextContent('深审请求包');
    expect(panel()).toHaveTextContent('平台补全了报文形态（仅补形态、不改内容）：HTTP 版本、Host 占位');
    expect(panel()).toHaveTextContent('入口巡检深审输出的请求包');
    expect(panel()).not.toHaveTextContent('未产出请求包');
    expect(screen.getByLabelText('HTTP 请求模板')).toHaveTextContent('POST /api/admin/orders/close?id=1 HTTP/1.1');
  });

  it('合并行请求包：标明来自哪一行', () => {
    render(<HttpRequestTemplatePanel record={{
      id: 160259,
      httpRequests: [{ raw: 'POST /a HTTP/1.1\r\nHost: h\r\n\r\n', origin: 'merged-secondary', sourceVulnerabilityId: 160264 }],
    }} />);

    expect(panel()).toHaveTextContent('合并行请求包');
    expect(panel()).toHaveTextContent('来自同入口的合并行 #160264');
  });
});

/** 懒加载壳：列表行不带请求包，展开时按需拉一次审计详情。 */
describe('LazyHttpRequestTemplatePanel', () => {
  beforeEach(() => {
    clearAuditDetailCache();
    vi.mocked(get).mockReset();
  });
  afterEach(cleanup);

  it('列表行没有请求包时拉审计详情补齐', async () => {
    vi.mocked(get).mockResolvedValue({
      httpRequests: [{ raw: 'POST /api/resource/file/avatar HTTP/1.1\r\nHost: {{host}}\r\n\r\n' }],
      httpRequestStatus: 'PACKET_AI',
    });
    render(<LazyHttpRequestTemplatePanel record={{ id: 160248, vulnNo: 'AVUL-SAST-00022003' }} />);

    expect(await screen.findByText('AI 请求包')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith('/api/defects/160248/audit-detail');
    expect(screen.getByLabelText('HTTP 请求模板')).toHaveTextContent('POST /api/resource/file/avatar HTTP/1.1');
  });

  it('行已带审计全文或请求包时不再请求', () => {
    render(<LazyHttpRequestTemplatePanel record={{ id: 160249, aiAuditResult: '完整审计报告' }} />);
    expect(get).not.toHaveBeenCalled();
    cleanup();
    render(<LazyHttpRequestTemplatePanel record={{ id: 160250, httpRequests: [{ raw: 'POST /x HTTP/1.1\r\nHost: h\r\n\r\n' }] }} />);
    expect(get).not.toHaveBeenCalled();
    expect(panel()).toHaveTextContent('AI 请求包');
  });

  it('详情拉取失败时按列表行已有信息展示', async () => {
    vi.mocked(get).mockRejectedValue(new Error('500'));
    render(<LazyHttpRequestTemplatePanel record={{ id: 160251, httpRequestStatus: 'ABSENT_ONE_STAGE' }} />);

    expect(await screen.findByText(/一审确认为漏洞/)).toBeInTheDocument();
    expect(panel().textContent).not.toContain('{{method}}');
  });
});
