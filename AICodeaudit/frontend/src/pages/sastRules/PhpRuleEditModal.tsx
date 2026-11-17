/**
 * 引擎种子规则轻量维护弹窗：PHP / JavaScript / C# / Python / C/C++ 规则由种子初始化，
 * 前端仅支持严重级别（小写，复扫时覆盖引擎默认）与描述调整，不支持改写正则。
 */
import React, { useEffect, useState } from 'react';
import { Form, Input, Modal, Select } from 'antd';
import { updateSastRule } from '../../services/sastRuleService';
import type { SastRule } from '../../types/sastRule';
import { PHP_SEVERITY_OPTIONS, RULE_LANGUAGE_META } from './constants';
import type { RuleMessageApi } from './constants';

const { TextArea } = Input;

interface PhpRuleEditModalProps {
  open: boolean;
  rule: SastRule | null;
  language?: 'php' | 'javascript' | 'csharp' | 'python' | 'cpp';
  messageApi: RuleMessageApi;
  onCancel: () => void;
  onSaved: () => void;
}

const PhpRuleEditModal: React.FC<PhpRuleEditModalProps> = ({
  open,
  rule,
  language = 'php',
  messageApi,
  onCancel,
  onSaved,
}) => {
  const [severity, setSeverity] = useState('high');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open && rule) {
      setSeverity(String(rule.severity || 'high').toLowerCase());
      setDescription(String(rule.ruleDescription || ''));
    }
  }, [open, rule]);

  const handleSave = async () => {
    if (!rule?.id) {
      return;
    }
    try {
      setSaving(true);
      await updateSastRule(rule.id, {
        ...rule,
        severity,
        ruleDescription: description,
      });
      const label = RULE_LANGUAGE_META[language].label;
      messageApi.success(`${label} 规则已更新（复扫生效）`);
      onSaved();
    } catch {
      messageApi.error('规则更新失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={rule ? `维护规则：${rule.ruleName}` : '维护规则'}
      open={open}
      onCancel={onCancel}
      onOk={handleSave}
      confirmLoading={saving}
      okText="保存"
      cancelText="取消"
    >
      <Form layout="vertical">
        <Form.Item label="严重级别（复扫时覆盖引擎默认级别）" required>
          <Select value={severity} onChange={setSeverity} options={PHP_SEVERITY_OPTIONS} />
        </Form.Item>
        <Form.Item label="规则描述">
          <TextArea
            rows={3}
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            placeholder="规则说明（展示用）"
          />
        </Form.Item>
      </Form>
    </Modal>
  );
};

export default PhpRuleEditModal;
