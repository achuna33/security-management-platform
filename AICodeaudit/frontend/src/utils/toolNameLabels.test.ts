import { describe, expect, it } from 'vitest';
import {
  TOOL_NAME_LABELS,
  isToolStepKey,
  stepKeyLabel,
  toolNameLabel,
  toolNameFromStepKey,
} from './toolNameLabels';

describe('工具名中文映射', () => {
  it('任务点名的四个工具都有中文名', () => {
    expect(toolNameLabel('supplement_methods')).toEqual({ label: '补充方法体', mapped: true });
    expect(toolNameLabel('expand_frontier')).toEqual({ label: '扩展调用边界', mapped: true });
    expect(toolNameLabel('run_sast_rules')).toEqual({ label: '运行检测规则', mapped: true });
    expect(toolNameLabel('re-grep')).toEqual({ label: '复核证据', mapped: true });
  });

  it('图查询三个方向的工具都有中文名（调用者 / 被调用者 / 复核零调用者）', () => {
    expect(toolNameLabel('query_callers')).toEqual({ label: '查询调用方', mapped: true });
    expect(toolNameLabel('query_callees')).toEqual({ label: '查询被调用方', mapped: true });
    expect(toolNameLabel('verify_no_callers')).toEqual({ label: '复核调用方', mapped: true });
    expect(toolNameLabel('tool:Query_Callees')).toEqual({ label: '查询被调用方', mapped: true });
  });

  it('映射表里没有任何一项把内部名漏给用户（值不能是内部标识符形态）', () => {
    for (const [key, label] of Object.entries(TOOL_NAME_LABELS)) {
      expect(label).not.toMatch(/^[a-z0-9_-]+$/);
      expect(label.length).toBeGreaterThan(0);
      expect(key.trim()).toBe(key);
    }
  });

  it('未映射的工具名原样返回并标记未映射（渲染方降为次要颜色）', () => {
    expect(toolNameLabel('some_future_tool')).toEqual({ label: 'some_future_tool', mapped: false });
  });

  it('容忍 tool: 前缀、首尾空白与大小写', () => {
    expect(toolNameLabel(' tool:Supplement_Methods ')).toEqual({ label: '补充方法体', mapped: true });
  });

  it('空工具名兜底为「工具」并标记未映射', () => {
    expect(toolNameLabel('')).toEqual({ label: '工具', mapped: false });
    expect(toolNameLabel(null)).toEqual({ label: '工具', mapped: false });
  });
});

describe('步骤 key 解析', () => {
  it('识别工具步骤并取出工具名', () => {
    expect(isToolStepKey('tool:re-grep')).toBe(true);
    expect(toolNameFromStepKey('tool:re-grep')).toBe('re-grep');
    expect(isToolStepKey('llm')).toBe(false);
    expect(toolNameFromStepKey('llm')).toBeNull();
    expect(toolNameFromStepKey(undefined)).toBeNull();
  });

  it('工具步骤走工具名映射，相位步骤查相位标签表', () => {
    const phaseLabels = { llm: '模型推理', saving: '保存结果' };
    expect(stepKeyLabel('tool:supplement_methods', phaseLabels)).toEqual({ label: '补充方法体', mapped: true });
    expect(stepKeyLabel('llm', phaseLabels)).toEqual({ label: '模型推理', mapped: true });
  });

  it('两边都没有的步骤：原样返回并标记未映射', () => {
    expect(stepKeyLabel('SOME_NEW_PHASE', {})).toEqual({ label: 'SOME_NEW_PHASE', mapped: false });
    expect(stepKeyLabel('', {})).toEqual({ label: '步骤', mapped: false });
  });
});
