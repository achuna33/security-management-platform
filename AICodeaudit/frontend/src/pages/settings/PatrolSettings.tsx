import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  InputNumber,
  Space,
  Switch,
  Typography,
} from 'antd';
import { ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import { get, put } from '../../utils/api';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Paragraph, Text } = Typography;

/** 设置面板 key（埋点 + 生效文案）。保存成功即提示「对之后新建的巡检任务生效」。 */
const PANEL_KEY = 'ai-patrol';

interface PatrolSettingsResponse {
  tokenBudgetPerJob?: number | null;
}

/**
 * AI 巡检系统设置（docs/巡检token熔断阈值设置设计-2026-11-07.md §3.1）：
 * 「巡检 Token 预算（每任务）」——「不限量」Switch 默认开（存 null）；
 * 关闭后 InputNumber 生效，达到阈值任务熔断收尾、剩余入口跳过。
 * 0 与空同义（不限量），保存归一为 null。
 */
const PatrolSettingsPanel: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [unlimited, setUnlimited] = useState(true);
  const [budget, setBudget] = useState<number | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<PatrolSettingsResponse>('/api/ai-audit/entry-patrol/settings');
      const stored = data?.tokenBudgetPerJob ?? null;
      setUnlimited(stored == null);
      setBudget(stored);
    } catch {
      toastSettingsError(PANEL_KEY, 'save', '加载巡检设置失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async () => {
    if (!unlimited && (budget == null || !Number.isInteger(budget) || budget < 0)) {
      toastSettingsError(PANEL_KEY, 'save', '请输入非负整数（0 视为不限量）');
      return;
    }
    setSaving(true);
    try {
      // 0 视为不限（与空同义，存储归一为 null）
      const normalized = unlimited || !budget ? null : budget;
      await put('/api/ai-audit/entry-patrol/settings', { tokenBudgetPerJob: normalized });
      toastSettingsSuccess(PANEL_KEY, 'save', normalized == null
        ? '已设为不限量（永不熔断）· 对之后新建的巡检任务生效'
        : `已设为 ${normalized.toLocaleString()} token · 对之后新建的巡检任务生效`);
      await loadSettings();
    } catch (e) {
      toastSettingsError(PANEL_KEY, 'save', e instanceof Error ? e.message : '保存失败，请检查输入');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>巡检 Token 预算</Text>} loading={loading}>
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        入口巡检的每任务 Token 预算：任务累计消耗（输入 + 输出）达到阈值即熔断收尾，
        剩余入口标记跳过（原因 TOKEN_BUDGET_CIRCUIT_BREAK）。不设阈值 = 不限量，任务仅受超时与模型限流约束。
      </Paragraph>
      <div style={{ marginBottom: 16 }}>
        <Text strong>巡检 Token 预算（每任务）</Text>
        <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <Text>不限量</Text>
          <Switch
            checkedChildren="开"
            unCheckedChildren="关"
            checked={unlimited}
            onChange={(checked: boolean) => {
              setUnlimited(checked);
              if (checked) {
                setBudget(null);
              }
            }}
          />
          {!unlimited && (
            <InputNumber
              min={0}
              step={10000}
              precision={0}
              value={budget ?? undefined}
              onChange={(v) => setBudget(v == null ? null : Number(v))}
              style={{ width: 240 }}
              addonAfter="token"
              placeholder="如 2,000,000"
            />
          )}
        </div>
        <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>
          {unlimited
            ? '当前：不限量（永不熔断）——默认态'
            : '到达阈值后任务熔断收尾，剩余入口跳过；0 与留空同义（不限量）'}
        </Text>
      </div>
      <Space wrap>
        <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
          保存
        </Button>
        <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void loadSettings()}>
          刷新
        </Button>
        <Text type="secondary" style={{ fontSize: 12 }}>
          仅影响新创建的巡检任务（创建时快照），进行中的任务不受影响
        </Text>
      </Space>
    </Card>
  );
};

export default PatrolSettingsPanel;
