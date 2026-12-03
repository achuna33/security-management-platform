/**
 * 运维告警面板（TODO-241 / OPS-03）：默认只看触发中、规则中文名、本地时间、维度可跳转、更新时间。
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AlertPanel from './AlertPanel';
import { get } from '../utils/api';

vi.mock('../utils/api', () => ({ get: vi.fn() }));

const LocationProbe = () => <div data-testid="location">{useLocation().search}</div>;

const firingRows = [
  {
    id: 3, ruleKey: 'supply_gap_file_present', severity: 'warning', status: 'FIRING',
    dimension: { projectId: 12, defectId: 7 }, metricName: 'gapCount', metricValue: 1, thresholdValue: 0,
    firstTriggeredAt: '2026-12-02T18:30:00Z', lastedMinutes: 90,
  },
  {
    id: 1, ruleKey: 'engine_offline', severity: 'critical', status: 'FIRING',
    dimension: { engineCode: 'NODE_SAST', instanceKey: 'node-worker:18089' }, metricName: 'engineStatus',
    metricValue: 0, firstTriggeredAt: '2026-11-23T02:15:00Z', lastedMinutes: 14400,
  },
];
const resolvedRows = [
  {
    id: 9, ruleKey: 'codestore_import_failed', severity: 'warning', status: 'RESOLVED',
    dimension: { projectId: 3 }, metricName: 'entryCount', metricValue: 4, thresholdValue: 0,
    firstTriggeredAt: '2026-12-01T01:00:00Z', resolvedAt: '2026-12-01T02:00:00Z', lastedMinutes: 60,
  },
];

function stubApi() {
  vi.mocked(get).mockImplementation(async (url: string) => {
    const status = new URL(url, 'http://x').searchParams.get('status');
    if (status === 'firing') {
      return { summary: { firingCount: 2, criticalFiringCount: 1, resolvedCount: 409, serverTime: '2026-12-03T03:00:00Z' }, alerts: firingRows };
    }
    if (status === 'resolved') {
      return { summary: { firingCount: 2, criticalFiringCount: 1, resolvedCount: 409, serverTime: '2026-12-03T03:00:00Z' }, alerts: resolvedRows };
    }
    return { summary: { firingCount: 2, criticalFiringCount: 1, resolvedCount: 409 }, alerts: [...firingRows, ...resolvedRows] };
  });
}

const renderPanel = () =>
  render(<MemoryRouter><AlertPanel /><LocationProbe /></MemoryRouter>);

describe('AlertPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    stubApi();
  });
  afterEach(cleanup);

  it('默认只请求并展示触发中的告警，规则显示中文名', async () => {
    renderPanel();

    expect(await screen.findByText('补码对账缺口')).toBeInTheDocument();
    expect(screen.getByText('引擎实例离线')).toBeInTheDocument();
    expect(screen.queryByText('补码内容库导入失败')).not.toBeInTheDocument();
    expect(vi.mocked(get).mock.calls.every(([url]) => String(url).includes('status=firing'))).toBe(true);
    expect(screen.getByText(/1 条严重告警触发中，共 2 条/)).toBeInTheDocument();
    expect(screen.getByText(/更新于 \d{2}:\d{2}:\d{2}（本地时间）/)).toBeInTheDocument();
  });

  it('时间按浏览器本地时区显示，不再是未标注的 UTC', async () => {
    renderPanel();

    const local = new Date('2026-11-23T02:15:00Z');
    const expected = `${local.getFullYear()}-${String(local.getMonth() + 1).padStart(2, '0')}-${String(local.getDate()).padStart(2, '0')} `
      + `${String(local.getHours()).padStart(2, '0')}:${String(local.getMinutes()).padStart(2, '0')}:${String(local.getSeconds()).padStart(2, '0')}`;
    expect(await screen.findByText(expected)).toBeInTheDocument();
  });

  it('点击引擎维度跳到引擎页签', async () => {
    renderPanel();

    fireEvent.click(await screen.findByRole('button', { name: /NODE_SAST \/ node-worker:18089/ }));

    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent('tab=engines'));
  });

  it('切到已恢复可见恢复时间，并提示只显示了最近一部分', async () => {
    renderPanel();
    await screen.findByText('补码对账缺口');

    fireEvent.click(screen.getByText('已恢复'));

    expect(await screen.findByText('补码内容库导入失败')).toBeInTheDocument();
    expect(screen.getByText(/于 \d{2}-\d{2} \d{2}:\d{2} 恢复/)).toBeInTheDocument();
    expect(screen.getByText(/已恢复的告警共 409 条，这里只显示最近的 1 条/)).toBeInTheDocument();
  });

  it('加载失败时横幅如实提示，不显示「无活跃告警」', async () => {
    vi.mocked(get).mockRejectedValue(new Error('网络异常'));
    renderPanel();

    expect(await screen.findByText(/告警数据加载异常/)).toBeInTheDocument();
    expect(screen.getByText(/刷新失败：网络异常/)).toBeInTheDocument();
    expect(screen.queryByText(/无触发中的告警/)).not.toBeInTheDocument();
  });
});
