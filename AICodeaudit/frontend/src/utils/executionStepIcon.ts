/**
 * 执行步骤图标：步骤携带的是图标 key（不是 emoji），渲染时在这里换成 antd 图标。
 * PHASE_META.icon、工具步骤与未知步骤都走 executionStepIcon；不认识的 key 回退到通用步骤图标。
 */
import { createElement, type ReactNode } from 'react';
import {
  ApiOutlined,
  AuditOutlined,
  CheckCircleOutlined,
  ExportOutlined,
  FileAddOutlined,
  InboxOutlined,
  LinkOutlined,
  RetweetOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  SettingOutlined,
  ToolOutlined,
} from '@ant-design/icons';

export type ExecutionStepIconKey =
  | 'context'
  | 'runtime'
  | 'llm'
  | 'supplement'
  | 'tool'
  | 'contract'
  | 'guard'
  | 'repair'
  | 'saving'
  | 'gate'
  | 'publish'
  | 'complete'
  | 'step';

const STEP_ICONS: Record<ExecutionStepIconKey, () => ReactNode> = {
  context: () => createElement(InboxOutlined),
  runtime: () => createElement(ApiOutlined),
  llm: () => createElement(RobotOutlined),
  supplement: () => createElement(FileAddOutlined),
  tool: () => createElement(ToolOutlined),
  contract: () => createElement(LinkOutlined),
  guard: () => createElement(SafetyCertificateOutlined),
  repair: () => createElement(RetweetOutlined),
  saving: () => createElement(SaveOutlined),
  gate: () => createElement(AuditOutlined),
  publish: () => createElement(ExportOutlined),
  complete: () => createElement(CheckCircleOutlined),
  step: () => createElement(SettingOutlined),
};

const DEFAULT_ICON_KEY: ExecutionStepIconKey = 'step';

/** 图标 key → antd 图标；空值或不认识的 key 回退到通用步骤图标 */
export function executionStepIcon(key?: string | null): ReactNode {
  const safeKey = (key ?? '').trim() as ExecutionStepIconKey;
  const factory = Object.prototype.hasOwnProperty.call(STEP_ICONS, safeKey)
    ? STEP_ICONS[safeKey]
    : STEP_ICONS[DEFAULT_ICON_KEY];
  return factory();
}
