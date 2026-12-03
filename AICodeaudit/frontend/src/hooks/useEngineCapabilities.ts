/**
 * 引擎能力可用性（引擎注册状态 × 派发通道）：能力选择入口据此禁用未注册/离线的引擎。
 *
 * 加载失败或尚未加载时 capabilities 为 null——调用方须按"状态未知"放行，不禁用任何选项：
 * 可用性查询故障不得把用户锁在项目配置之外。
 */
import { useEffect, useState } from 'react';
import {
  fetchEngineCapabilities,
  type EngineCapabilitiesResponse,
} from '../services/engineCapability';

const CACHE_TTL_MS = 30_000;

let cached: { at: number; data: EngineCapabilitiesResponse } | null = null;
let inFlight: Promise<EngineCapabilitiesResponse> | null = null;

/** 模块级共享缓存 + 在途请求合并：多个页面同时挂载只打一次后端。 */
export const loadEngineCapabilities = (): Promise<EngineCapabilitiesResponse> => {
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) {
    return Promise.resolve(cached.data);
  }
  if (!inFlight) {
    inFlight = fetchEngineCapabilities()
      .then((data) => {
        cached = { at: Date.now(), data };
        return data;
      })
      .finally(() => {
        inFlight = null;
      });
  }
  return inFlight;
};

export interface EngineCapabilitiesState {
  /** null = 尚未加载或加载失败，按状态未知处理 */
  capabilities: EngineCapabilitiesResponse | null;
  loading: boolean;
  error: string;
}

export const useEngineCapabilities = (): EngineCapabilitiesState => {
  const [capabilities, setCapabilities] = useState<EngineCapabilitiesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    loadEngineCapabilities()
      .then((data) => {
        if (!cancelled) {
          setCapabilities(data);
        }
      })
      .catch((loadError) => {
        if (!cancelled) {
          setError(loadError instanceof Error ? loadError.message : '加载引擎能力失败');
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return { capabilities, loading, error };
};
