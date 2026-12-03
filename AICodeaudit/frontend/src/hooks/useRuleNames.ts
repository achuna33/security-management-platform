import { useEffect, useState } from 'react';
import { loadRuleNames } from '../utils/ruleNames';

export type RuleNamesState =
  | { status: 'loading' }
  | { status: 'ready'; names: ReadonlySet<string> }
  | { status: 'failed' };

/**
 * 规则名集合的加载状态：加载中先不显示「修复建议」，避免规则名闪现一下再消失；
 * 加载失败则退回只看记录本身的判定（宁可多显示，也不因为辅助数据缺失而一直不显示）。
 */
export const useRuleNames = (): RuleNamesState => {
  const [state, setState] = useState<RuleNamesState>({ status: 'loading' });

  useEffect(() => {
    let cancelled = false;
    loadRuleNames()
      .then((names) => {
        if (!cancelled) {
          setState({ status: 'ready', names });
        }
      })
      .catch((error) => {
        if (!cancelled) {
          console.error('获取规则名集合失败:', error);
          setState({ status: 'failed' });
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return state;
};
