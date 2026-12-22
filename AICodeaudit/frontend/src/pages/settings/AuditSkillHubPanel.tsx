import React from 'react';
import { Tabs } from 'antd';
import AuditSkillSettingsPanel from './AuditSkillSettings';
import AiMemDocumentSettingsPanel from './AiMemDocumentSettings';

/** 审计技能页的两个内嵌子页：技能包 / 巡检引擎使用的 Skill、Playbook 文档 */
export type AuditSkillSection = 'skills' | 'docs';

interface AuditSkillHubPanelProps {
  activeKey: AuditSkillSection;
  onChange: (next: AuditSkillSection) => void;
}

/**
 * 「审计技能」页：技能包和巡检文档都是"AI 审计时用的 Skill 内容"（内置 + 覆盖 + ZIP 导入导出），
 * 原来各占一个标签页，现合并为一页的两个子页。子页用内嵌标签切换，未访问过的子页不挂载。
 */
const AuditSkillHubPanel: React.FC<AuditSkillHubPanelProps> = ({ activeKey, onChange }) => (
  <Tabs
    activeKey={activeKey}
    onChange={(key) => onChange(key as AuditSkillSection)}
    items={[
      {
        key: 'skills',
        label: '技能包',
        children: <AuditSkillSettingsPanel />,
      },
      {
        key: 'docs',
        label: '巡检文档',
        children: <AiMemDocumentSettingsPanel />,
      },
    ]}
  />
);

export default AuditSkillHubPanel;
