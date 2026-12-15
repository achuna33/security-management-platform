import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ProjectKnowledgeSection from './ProjectKnowledgeSection';
import { get, post } from '../utils/api';

vi.mock('../utils/api', () => ({ get: vi.fn(), post: vi.fn() }));

const mockedGet = vi.mocked(get);
const mockedPost = vi.mocked(post);

const distillButton = () => screen.getByRole('button', { name: /重新蒸馏/ });
const refreshButton = () => screen.getByRole('button', { name: /刷\s*新/ });

const knowledgeItem = (overrides: Record<string, unknown> = {}) => ({
  id: 1,
  kind: 'ARCH_FACT',
  title: '三个拦截器统一注册于 /api/**',
  content: 'WebMvcConfig 在 /api/** 上按序注册三个拦截器',
  origin: 'AGENT_DISTILL',
  status: 'ACTIVE',
  updatedAt: '2026-12-13T10:20:31',
  evidence: [{ file: 'src/main/java/com/acme/config/WebMvcConfig.java', line: 32, quote: 'addInterceptors' }],
  sourceFile: 'src/main/java/com/acme/config/WebMvcConfig.java',
  ...overrides,
});

const response = (overrides: Record<string, unknown> = {}) => ({
  available: true,
  items: [] as unknown[],
  total: 0,
  distillEnabled: true,
  injectEnabled: true,
  running: false,
  lastRun: null,
  ...overrides,
});

const allFilteredRun = {
  at: '2026-12-13T10:20:31',
  eventType: 'KNOWLEDGE_DISTILL_COMPLETED',
  status: 'success',
  outcome: 'ALL_FILTERED',
  model: 'glm-4.5',
  factCount: 10,
  accepted: 0,
  filtered: 10,
  reasons: { FILTER_EVIDENCE_CLASS_NOT_FOUND: 9, FILTER_EVIDENCE_UNRESOLVED: 1 },
  items: [
    { title: '鉴权体系位置', kind: 'ARCH_FACT', disposition: 'FILTER_EVIDENCE_CLASS_NOT_FOUND', detail: '证据 0/1 可定位' },
    { title: '导出入口', kind: 'ARCH_FACT', disposition: 'FILTER_EVIDENCE_UNRESOLVED', detail: '制品内无此条目' },
  ],
};

/**
 * 项目知识区块：蒸馏状态行、手动重新蒸馏、错误态与证据展示。
 * 接口失败必须显示为错误，不能回落成「暂无知识」——那正是线上「一直为空」看不出原因的问题。
 */
describe('ProjectKnowledgeSection', () => {
  afterEach(cleanup);

  beforeEach(() => {
    mockedGet.mockReset();
    mockedPost.mockReset();
  });

  it('接口失败时展示错误态，不回落为「暂无知识」', async () => {
    mockedGet.mockRejectedValue(new Error('网络异常'));
    render(<ProjectKnowledgeSection projectId="72" />);

    expect(await screen.findByText('项目知识读取失败')).toBeInTheDocument();
    expect(screen.getByText('网络异常')).toBeInTheDocument();
    expect(screen.queryByText('暂无知识')).toBeNull();
    expect(screen.queryByText(/完成一次入口巡检或批量审计后/)).toBeNull();
    // 读不到状态时没有蒸馏入口：不能在不知道开关与运行状态的情况下触发
    expect(screen.queryByRole('button', { name: /重新蒸馏/ })).toBeNull();
  });

  it('错误态可以重试，恢复后正常展示', async () => {
    mockedGet.mockRejectedValueOnce(new Error('网络异常'));
    mockedGet.mockResolvedValue(response({ items: [knowledgeItem()], total: 1 }));
    render(<ProjectKnowledgeSection projectId="72" />);
    await screen.findByText('项目知识读取失败');

    fireEvent.click(screen.getByRole('button', { name: /重\s*试/ }));

    expect(await screen.findByText('已沉淀 1 条')).toBeInTheDocument();
    expect(screen.queryByText('项目知识读取失败')).toBeNull();
    expect(distillButton()).toBeEnabled();
  });

  it('没有知识时用与实现一致的空态文案，并允许手动蒸馏', async () => {
    mockedGet.mockResolvedValue(response());
    render(<ProjectKnowledgeSection projectId="72" />);

    expect(await screen.findByText('暂无知识')).toBeInTheDocument();
    expect(screen.getByText('完成一次入口巡检或批量审计后，这里会出现自动沉淀的项目事实')).toBeInTheDocument();
    expect(distillButton()).toBeEnabled();
  });

  it('状态行给出上次蒸馏的时间、结果、模型与条数，以及未入库原因分布', async () => {
    mockedGet.mockResolvedValue(response({ lastRun: allFilteredRun }));
    render(<ProjectKnowledgeSection projectId="72" />);

    const status = await screen.findByTestId('knowledge-last-run');
    expect(status).toHaveTextContent('上次蒸馏 2026-12-13 10:20 · 全部未通过校验 · 模型 glm-4.5 · 提出 10 条 / 入库 0 条 / 未通过 10 条');
    expect(screen.getByText('证据类不在制品内 9')).toBeInTheDocument();
    expect(screen.getByText('证据路径无法定位 1')).toBeInTheDocument();

    // 逐条处置默认收起，展开后才挂载
    expect(screen.queryByText('鉴权体系位置')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '查看逐条处置（2）' }));
    expect(screen.getByText('鉴权体系位置')).toBeInTheDocument();
    expect(screen.getByText(/证据 0\/1 可定位/)).toBeInTheDocument();
    expect(screen.getByText('证据类不在制品内')).toBeInTheDocument();
    expect(screen.getByText('制品内无此条目')).toBeInTheDocument();
  });

  it('触发未执行时说明原因；失败时给出错误信息', async () => {
    mockedGet.mockResolvedValue(
      response({ lastRun: { at: '2026-12-13T11:00:00', eventType: 'KNOWLEDGE_DISTILL_SKIPPED', status: 'skipped', reason: 'NO_NEW_CORPUS' } }),
    );
    const first = render(<ProjectKnowledgeSection projectId="72" />);
    expect(await screen.findByTestId('knowledge-last-run')).toHaveTextContent('未执行：语料与上次相同');
    first.unmount();

    mockedGet.mockResolvedValue(
      response({ lastRun: { at: '2026-12-13T11:00:00', eventType: 'KNOWLEDGE_DISTILL_COMPLETED', status: 'failed', errorCode: 'ARTIFACT_UNAVAILABLE', errorMessage: '项目代码包无法打开' } }),
    );
    render(<ProjectKnowledgeSection projectId="72" />);
    expect(await screen.findByTestId('knowledge-last-run')).toHaveTextContent('项目代码包无法打开');
  });

  it('每条知识展示证据引用、语料摘录与来源文件', async () => {
    mockedGet.mockResolvedValue(
      response({
        total: 2,
        items: [
          knowledgeItem(),
          knowledgeItem({
            id: 2,
            title: '鉴权控制注册汇总',
            kind: 'AUTHZ_CONTROL',
            origin: 'DETERMINISTIC',
            status: 'STALE',
            evidence: [],
            sourceFile: null,
          }),
        ],
      }),
    );
    render(<ProjectKnowledgeSection projectId="72" />);

    expect(await screen.findByText('已沉淀 2 条')).toBeInTheDocument();
    expect(screen.getByText('src/main/java/com/acme/config/WebMvcConfig.java:32')).toBeInTheDocument();
    // quote 是模型从清单里摘的文字，不是源码引文
    expect(screen.getByText('语料摘录：addInterceptors')).toBeInTheDocument();
    expect(screen.getByText('来源文件：src/main/java/com/acme/config/WebMvcConfig.java')).toBeInTheDocument();
    expect(screen.getByText('已失效（不再注入）')).toBeInTheDocument();
    expect(screen.getByText('确定性提取')).toBeInTheDocument();
  });

  it('点击重新蒸馏提交后台任务并提示；运行中按钮不可再点', async () => {
    mockedGet.mockResolvedValue(response({ items: [knowledgeItem()], total: 1 }));
    mockedPost.mockResolvedValue({ accepted: true, message: '已提交，蒸馏在后台执行，完成后自动刷新' });
    render(<ProjectKnowledgeSection projectId="72" />);
    await screen.findByText('已沉淀 1 条');

    fireEvent.click(distillButton());

    await waitFor(() => expect(mockedPost).toHaveBeenCalledTimes(1));
    expect(mockedPost).toHaveBeenCalledWith('/api/ai-audit/knowledge/distill?projectId=72', {});
    expect(await screen.findByText('已提交，蒸馏在后台执行，完成后自动刷新')).toBeInTheDocument();

    cleanup();
    mockedGet.mockResolvedValue(response({ items: [knowledgeItem()], total: 1, running: true }));
    render(<ProjectKnowledgeSection projectId="72" />);
    expect(await screen.findByText('蒸馏中')).toBeInTheDocument();
    // antd Button 的 loading 态在首帧之后才生效：全量并发下首帧 class 还没挂上，按行为等待
    await waitFor(() => expect(distillButton()).toHaveClass('ant-btn-loading'));
  });

  it('运行中或开关关闭时，后端拒绝提交的原因直接展示', async () => {
    mockedGet.mockResolvedValue(response({ items: [knowledgeItem()], total: 1 }));
    mockedPost.mockResolvedValue({ accepted: false, message: '该项目的蒸馏正在进行中，请稍后刷新' });
    render(<ProjectKnowledgeSection projectId="72" />);
    await screen.findByText('已沉淀 1 条');

    fireEvent.click(distillButton());

    expect(await screen.findByText('该项目的蒸馏正在进行中，请稍后刷新')).toBeInTheDocument();

    cleanup();
    mockedGet.mockResolvedValue(
      response({ distillEnabled: false, injectEnabled: false, items: [knowledgeItem()], total: 1 }),
    );
    render(<ProjectKnowledgeSection projectId="72" />);
    expect(await screen.findByText('自动蒸馏已关闭')).toBeInTheDocument();
    expect(screen.getByText('知识注入已关闭')).toBeInTheDocument();
    expect(distillButton()).toBeDisabled();
  });

  it('手动刷新重新读取', async () => {
    mockedGet.mockResolvedValue(response());
    render(<ProjectKnowledgeSection projectId="72" />);
    await screen.findByText('暂无知识');
    expect(mockedGet).toHaveBeenCalledTimes(1);

    fireEvent.click(refreshButton());

    await waitFor(() => expect(mockedGet).toHaveBeenCalledTimes(2));
    expect(mockedGet).toHaveBeenLastCalledWith('/api/ai-audit/knowledge?projectId=72');
  });
});
