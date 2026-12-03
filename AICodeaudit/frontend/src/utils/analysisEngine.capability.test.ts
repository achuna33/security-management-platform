import { describe, expect, it } from 'vitest';
import type {
  EngineCapabilitiesResponse,
  EngineCapability,
  EngineCapabilityState,
  LanguageCapability,
} from '../services/engineCapability';
import {
  engineUnavailableReason,
  gateOptionsByCapability,
  languageUnavailableReason,
} from './analysisEngine';

const engine = (engineCode: string, state: EngineCapabilityState): EngineCapability => ({
  engineCode,
  engineName: `${engineCode} 引擎`,
  state,
  available: ['ONLINE', 'LOCAL', 'STATIC', 'BUILT_IN'].includes(state),
  totalInstances: 1,
  onlineInstances: state === 'ONLINE' ? 1 : 0,
});

const language = (
  code: string,
  engineCode: string,
  state: EngineCapabilityState,
): LanguageCapability => ({
  language: code,
  engineCode,
  engineName: `${engineCode} 引擎`,
  state,
  available: ['ONLINE', 'LOCAL', 'STATIC', 'BUILT_IN'].includes(state),
});

/** 注册表在收心跳的快照：Go 已注册但离线、PHP 从未注册、Node 在线、Python 未启用。 */
const CAPABILITIES: EngineCapabilitiesResponse = {
  registryOperational: true,
  checkedAt: '2026-11-26T01:00:00Z',
  engines: [
    engine('GO_DEEP', 'OFFLINE'),
    engine('PHP_SAST', 'UNREGISTERED'),
    engine('NODE_SAST', 'ONLINE'),
    engine('PYTHON_SAST', 'NOT_CONFIGURED'),
  ],
  languages: [
    language('java源码', 'INTERNAL', 'BUILT_IN'),
    language('java字节码', 'INTERNAL', 'BUILT_IN'),
    language('go', 'GO_DEEP', 'OFFLINE'),
    language('php', 'PHP_SAST', 'UNREGISTERED'),
    language('javascript', 'NODE_SAST', 'ONLINE'),
    language('python', 'PYTHON_SAST', 'NOT_CONFIGURED'),
  ],
};

describe('语言可用性随引擎注册状态（能力展示与引擎注册对齐）', () => {
  it('未注册 / 离线 / 未启用的引擎给出对应原因，在线与内置不给', () => {
    expect(languageUnavailableReason('php', CAPABILITIES)).toBe('引擎未注册');
    expect(languageUnavailableReason('go', CAPABILITIES)).toBe('引擎离线');
    expect(languageUnavailableReason('python', CAPABILITIES)).toBe('引擎未启用');
    expect(languageUnavailableReason('javascript', CAPABILITIES)).toBeNull();
    expect(languageUnavailableReason('java源码', CAPABILITIES)).toBeNull();
  });

  it('新建项目弹窗的裸 java 与项目配置的 java源码/java字节码 同属内置引擎', () => {
    expect(languageUnavailableReason('java', CAPABILITIES)).toBeNull();
    expect(languageUnavailableReason('java字节码', CAPABILITIES)).toBeNull();
    expect(languageUnavailableReason(' java ', CAPABILITIES)).toBeNull();
  });

  it('能力未知（未加载 / 加载失败）时不判定任何语言不可用', () => {
    expect(languageUnavailableReason('php', null)).toBeNull();
    expect(engineUnavailableReason('PHP内置引擎', null)).toBeNull();
  });

  it('后端未覆盖的语言码不误伤', () => {
    expect(languageUnavailableReason('rust', CAPABILITIES)).toBeNull();
    expect(languageUnavailableReason('', CAPABILITIES)).toBeNull();
  });
});

describe('引擎可用性随注册状态', () => {
  it('按归一后的引擎码查表（存量引擎名同样生效）', () => {
    expect(engineUnavailableReason('PHP内置引擎', CAPABILITIES)).toBe('引擎未注册');
    expect(engineUnavailableReason('PHP 内置引擎', CAPABILITIES)).toBe('引擎未注册');
    expect(engineUnavailableReason('Go高精度引擎', CAPABILITIES)).toBe('引擎离线');
    expect(engineUnavailableReason('Python内置引擎', CAPABILITIES)).toBe('引擎未启用');
    expect(engineUnavailableReason('Node内置引擎', CAPABILITIES)).toBeNull();
  });

  it('不受注册表管辖的引擎（内置 / CodeQL / AI 巡检）保持可选', () => {
    expect(engineUnavailableReason('内置引擎', CAPABILITIES)).toBeNull();
    expect(engineUnavailableReason('CodeQL', CAPABILITIES)).toBeNull();
    expect(engineUnavailableReason('AI技能引擎', CAPABILITIES)).toBeNull();
  });
});

describe('gateOptionsByCapability：只装饰不可用项', () => {
  const options = [
    { value: 'go', label: 'Go' },
    { value: 'php', label: 'PHP' },
    { value: 'java', label: 'Java' },
  ];

  it('不可用项追加原因后缀并禁用，其余原样返回且顺序不变', () => {
    const gated = gateOptionsByCapability(options, (option) =>
      languageUnavailableReason(option.value, CAPABILITIES));
    expect(gated).toEqual([
      { value: 'go', label: 'Go（引擎离线）', disabled: true },
      { value: 'php', label: 'PHP（引擎未注册）', disabled: true },
      { value: 'java', label: 'Java' },
    ]);
  });

  it('不改动入参数组，保留选项上的其它字段', () => {
    const rich = [{ value: 'cpp', label: 'C/C++', extra: 'keep' }];
    const gated = gateOptionsByCapability(rich, (option) =>
      languageUnavailableReason(option.value, CAPABILITIES));
    expect(gated[0]).toEqual({ value: 'cpp', label: 'C/C++', extra: 'keep' });
    expect(rich[0]).toEqual({ value: 'cpp', label: 'C/C++', extra: 'keep' });
  });

  it('能力未知时整组选项原样可用', () => {
    const gated = gateOptionsByCapability(options, (option) => languageUnavailableReason(option.value, null));
    expect(gated).toEqual(options);
  });
});
