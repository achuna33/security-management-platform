import { useEffect, useState } from 'react';
import { getAiCalibration } from '../../../api/findings';
import type { AiCalibration } from '../../../types/finding';
import { CALIBRATION_WINDOW_DAYS } from './aiConclusionModel';

const TTL_MS = 5 * 60 * 1000;

type CacheEntry = { at: number; value: Promise<AiCalibration | null> };

/** 按项目缓存：同一项目连续打开多条漏洞时，一致率取同一份，不逐条请求。 */
const cache = new Map<string, CacheEntry>();

/**
 * 取项目的一致率（近 30 天），按项目缓存 5 分钟。
 * 取不到返回 null——卡片就不显示这一行，不补"暂无"也不报错。失败的请求不缓存，下次打开会重试。
 */
export const loadAiCalibration = (projectId: number | string): Promise<AiCalibration | null> => {
  const key = String(projectId);
  const now = Date.now();
  const hit = cache.get(key);
  if (hit && now - hit.at < TTL_MS) return hit.value;
  const value: Promise<AiCalibration | null> = getAiCalibration(projectId, { windowDays: CALIBRATION_WINDOW_DAYS })
    .catch(() => {
      if (cache.get(key)?.value === value) cache.delete(key);
      return null;
    });
  cache.set(key, { at: now, value });
  return value;
};

/** 测试用：清空缓存。 */
export const resetAiCalibrationCache = (): void => {
  cache.clear();
};

/**
 * 详情面板用的一致率：enabled 时才取（有终局 AI 结论才有可比的样本），projectId 变化后旧值不串用。
 */
export const useAiCalibration = (
  projectId: number | string | null | undefined,
  enabled: boolean
): AiCalibration | null => {
  const [state, setState] = useState<{ key: string; value: AiCalibration | null } | null>(null);
  const key = projectId == null || String(projectId).trim() === '' ? null : String(projectId);
  useEffect(() => {
    if (!enabled || key == null) return;
    let cancelled = false;
    loadAiCalibration(key).then((value) => {
      if (!cancelled) setState({ key, value });
    });
    return () => {
      cancelled = true;
    };
  }, [key, enabled]);
  return state && state.key === key ? state.value : null;
};
