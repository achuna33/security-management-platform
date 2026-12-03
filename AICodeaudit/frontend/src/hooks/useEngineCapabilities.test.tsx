/**
 * useEngineCapabilities 测试（vitest + @testing-library）：
 * 1. 能力快照来自 GET /api/system-monitor/engines/capabilities；
 * 2. 加载失败时 capabilities 为 null——调用方按"状态未知"放行，不禁用任何选项；
 * 3. 模块级缓存 + 在途合并：同时挂载的多个页面只请求一次。
 */
import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EngineCapabilitiesResponse } from '../services/engineCapability';

const getMock = vi.fn();

vi.mock('../utils/api', () => ({
  get: (...args: unknown[]) => getMock(...args),
}));

const CAPABILITIES: EngineCapabilitiesResponse = {
  registryOperational: true,
  checkedAt: '2026-11-26T01:00:00Z',
  engines: [
    {
      engineCode: 'PHP_SAST',
      engineName: 'PHP 静态分析引擎',
      state: 'UNREGISTERED',
      available: false,
      totalInstances: 0,
      onlineInstances: 0,
    },
  ],
  languages: [
    {
      language: 'php',
      engineCode: 'PHP_SAST',
      engineName: 'PHP 静态分析引擎',
      state: 'UNREGISTERED',
      available: false,
    },
  ],
};

type HookModule = typeof import('./useEngineCapabilities');

/** 模块级缓存跨用例共享：每个用例重置模块，拿一份干净的缓存。 */
const loadFreshModule = async (): Promise<HookModule> => {
  vi.resetModules();
  return import('./useEngineCapabilities');
};

describe('useEngineCapabilities', () => {
  beforeEach(() => {
    getMock.mockReset();
  });

  it('加载成功后返回能力快照，并请求约定的可用性端点', async () => {
    getMock.mockResolvedValue(CAPABILITIES);
    const { useEngineCapabilities } = await loadFreshModule();
    const { result } = renderHook(() => useEngineCapabilities());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(getMock).toHaveBeenCalledTimes(1);
    expect(getMock).toHaveBeenCalledWith('/api/system-monitor/engines/capabilities');
    expect(result.current.capabilities).toEqual(CAPABILITIES);
    expect(result.current.error).toBe('');
  });

  it('加载失败时 capabilities 为 null 并给出错误（调用方按状态未知放行）', async () => {
    getMock.mockRejectedValue(new Error('网络异常'));
    const { useEngineCapabilities } = await loadFreshModule();
    const { result } = renderHook(() => useEngineCapabilities());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.capabilities).toBeNull();
    expect(result.current.error).toBe('网络异常');
  });

  it('同时挂载的多个页面共享在途请求，只打一次后端', async () => {
    getMock.mockResolvedValue(CAPABILITIES);
    const { useEngineCapabilities } = await loadFreshModule();
    const first = renderHook(() => useEngineCapabilities());
    const second = renderHook(() => useEngineCapabilities());

    await waitFor(() => {
      expect(first.result.current.loading).toBe(false);
      expect(second.result.current.loading).toBe(false);
    });
    expect(getMock).toHaveBeenCalledTimes(1);
    expect(first.result.current.capabilities).toEqual(CAPABILITIES);
    expect(second.result.current.capabilities).toEqual(CAPABILITIES);
  });
});
