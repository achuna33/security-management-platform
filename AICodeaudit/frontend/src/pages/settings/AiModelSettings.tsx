import React, { useCallback, useState } from 'react';
import { Space } from 'antd';
import AiConfigOverviewPanel from './AiConfigOverviewPanel';
import AiProviderRegistryPanel from './AiProviderRegistryPanel';

/**
 * 「AI 模型」页：原来拆成「AI 配置总览」和「模型与密钥」两页——
 * 用途绑定只能在前者改、供应商条目只能在后者改，配通一次 AI 要在两页之间来回跳。
 * 现合并为一页：上半回答"哪个用途用哪个条目和模型、是否就绪"，下半维护条目本身；
 * 两个表通过信号互相刷新，任一处改动后另一处立即跟上。
 * （原「AI 模型配置」四元组页已收敛到这里，深链 ?tab=ai-model 经别名跳到本页。）
 */
const AiModelSettingsPanel: React.FC = () => {
  // entriesTick：条目变了 → 上方的用途就绪表重读；bindingsTick：绑定变了 → 下方的「被用途引用」列重读
  const [entriesTick, setEntriesTick] = useState(0);
  const [bindingsTick, setBindingsTick] = useState(0);
  const notifyEntriesChanged = useCallback(() => setEntriesTick((tick) => tick + 1), []);
  const notifyBindingsChanged = useCallback(() => setBindingsTick((tick) => tick + 1), []);

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <AiConfigOverviewPanel reloadSignal={entriesTick} onBindingsChanged={notifyBindingsChanged} />
      <AiProviderRegistryPanel reloadSignal={bindingsTick} onEntriesChanged={notifyEntriesChanged} />
    </Space>
  );
};

export default AiModelSettingsPanel;
