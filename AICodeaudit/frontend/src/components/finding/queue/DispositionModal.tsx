import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Checkbox, DatePicker, Form, Input, Modal, Select, Space, Tag, Typography, type AlertProps } from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import type { AssignableUser } from '../../../types/finding';
import { normalizeSeverity, severityLabel } from '../../../utils/severityDisplay';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { SeverityTag } from '../primitives';
import { FALSE_POSITIVE_PRESET_REASONS } from '../dispositionPresets';
import type { ActionRequest } from './queueActionContext';
import { findingNumber, rowHeadline } from './queueModel';
import {
  BATCH_SAMPLE_SIZE,
  FALSE_POSITIVE_GATE_TEXT,
  isNoInputSourceReason,
  MARK_FIXED_WARNING,
  NO_INPUT_SOURCE_BLOCK_TEXT,
  NOTIFY_TIP,
  REASON_MAX_LENGTH,
  RISK_ACCEPTANCE_DEFAULT_DAYS,
  RISK_ACCEPTANCE_TIP,
  RETEST_TIP,
} from './queueVocabulary';
import { numericStyle } from './queueStyles';

export type DispositionValues = {
  reason?: string;
  preset?: string;
  assigneeUserId?: number;
  dueDate?: Dayjs | null;
  expiresAt?: Dayjs | null;
  remark?: string;
  justification?: string;
  confirmed?: boolean;
};

export type SubmitResult = { ok: boolean; text: string; /** 成功后要跳去「发起扫描」 */ next?: 'request_scan' };

type DispositionModalProps = {
  request: ActionRequest | null;
  assignableUsers: AssignableUser[];
  /** 可指派用户接口不可用（未部署或无权限）：指派类动作无法提交 */
  assignableUnavailable?: boolean;
  onSample: (rows: ScopeRow[]) => void;
  onSubmit: (request: ActionRequest, values: DispositionValues) => Promise<SubmitResult>;
  onClose: () => void;
};

const TITLES: Record<ActionRequest['kind'], string> = {
  confirm_assign: '确认并指派',
  batch_confirm: '批量确认',
  false_positive: '标为误报',
  batch_false_positive: '批量标为误报',
  assign: '指派',
  ignore: '标为已忽略',
  batch_ignore: '批量标为已忽略',
  risk_accept: '风险接受',
  retest: '发起复测',
  batch_retest: '批量发起复测',
  notify: '通报到漏洞运营',
  mark_fixed: '标记已修复（未经复测）',
  reopen: '重开',
  revert: '撤销处置',
  dissent_ai: '不认同 AI 结论',
};

/**
 * 确认按钮的文案：与工作台详情弹窗（detail/dispositionForm）同动作同名，同一动作两个入口
 * 读起来一致；批量动作写明条数。
 */
const okTextFor = (kind: ActionRequest['kind'], rowCount: number): string => {
  switch (kind) {
    case 'confirm_assign':
    case 'batch_confirm':
      return '确认';
    case 'false_positive':
      return '标为误报';
    case 'batch_false_positive':
      return `确认将 ${rowCount} 条标为误报`;
    case 'assign':
      return '指派';
    case 'ignore':
      return '标为已忽略';
    case 'batch_ignore':
      return `确认将 ${rowCount} 条标为已忽略`;
    case 'risk_accept':
      return '接受风险';
    case 'retest':
      return '去发起扫描';
    case 'batch_retest':
      return `确认将 ${rowCount} 条记入复测名单`;
    case 'notify':
      return '通报';
    case 'mark_fixed':
      return '标记已修复';
    case 'reopen':
      return '重开';
    case 'dissent_ai':
      return '提交';
    default:
      return '确定';
  }
};

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const Targets: React.FC<{ rows: ScopeRow[] }> = ({ rows }) => {
  const tokens = useThemeTokens();
  if (rows.length === 1) {
    const row = rows[0];
    return (
      <Space size={8} wrap>
        <SeverityTag severity={row.severity} />
        <Typography.Text strong style={{ fontSize: 13 }}>
          {rowHeadline(row)}
        </Typography.Text>
        <Typography.Text style={{ ...numericStyle, fontFamily: 'var(--font-mono, monospace)', fontSize: 12, color: tokens.color.text.tertiary }}>
          {findingNumber(row)}
        </Typography.Text>
      </Space>
    );
  }
  const counts = new Map<string, number>();
  for (const row of rows) {
    const key = normalizeSeverity(row.severity);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return (
    <Space size={6} wrap>
      <Typography.Text strong style={{ ...numericStyle }}>
        共 {rows.length} 条
      </Typography.Text>
      {SEVERITY_ORDER.filter((key) => (counts.get(key) ?? 0) > 0).map((key) => (
        <Tag key={key} style={{ margin: 0, fontVariantNumeric: 'tabular-nums' }}>
          {severityLabel(key)} {counts.get(key)}
        </Tag>
      ))}
    </Space>
  );
};

type AlertBoxProps = { type: AlertProps['type']; children: React.ReactNode };

const AlertBox: React.FC<AlertBoxProps> = ({ type, children }) => <Alert type={type} showIcon title={children} style={{ marginTop: 12 }} />;

/** 理由必填，并拦住「未发现输入源」——未发现不等于不可达，不能作为判定误报的依据。 */
const useReasonRules = (): NonNullable<React.ComponentProps<typeof Form.Item>['rules']> =>
  useMemo(
    () => [
      {
        validator: (_: unknown, value: string | undefined) => {
          const text = (value || '').trim();
          if (!text) return Promise.reject(new Error('请填写理由'));
          if (text.length > REASON_MAX_LENGTH) return Promise.reject(new Error(`理由不能超过 ${REASON_MAX_LENGTH} 字`));
          if (isNoInputSourceReason(text)) return Promise.reject(new Error(NO_INPUT_SOURCE_BLOCK_TEXT));
          return Promise.resolve();
        },
      },
    ],
    []
  );

/** 理由必填（不带误报专用的「未发现输入源」拦截：已忽略本来就是承接它的出口）。 */
const usePlainReasonRules = (): NonNullable<React.ComponentProps<typeof Form.Item>['rules']> =>
  useMemo(
    () => [
      {
        validator: (_: unknown, value: string | undefined) => {
          const text = (value || '').trim();
          if (!text) return Promise.reject(new Error('请填写理由'));
          if (text.length > REASON_MAX_LENGTH) return Promise.reject(new Error(`理由不能超过 ${REASON_MAX_LENGTH} 字`));
          return Promise.resolve();
        },
      },
    ],
    []
  );

/**
 * 处置弹窗：一个组件按动作类型切换表单。误报必填理由并显示守门文案；风险接受到期日必填；
 * 标记已修复（未经复测）是降级入口，必填理由并二次确认；批量误报另带抽检入口与二次确认。
 */
const DispositionModal: React.FC<DispositionModalProps> = ({ request, assignableUsers, assignableUnavailable = false, onSample, onSubmit, onClose }) => {
  const [form] = Form.useForm<DispositionValues>();
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reasonRules = useReasonRules();
  const plainReasonRules = usePlainReasonRules();
  const kind = request?.kind ?? 'confirm_assign';
  const rows = useMemo(() => request?.rows ?? [], [request]);
  const isFalsePositive = kind === 'false_positive' || kind === 'batch_false_positive';
  const needsAssign = kind === 'assign' || kind === 'confirm_assign' || kind === 'batch_confirm';
  const assignRequired = kind === 'assign';

  useEffect(() => {
    if (request) {
      form.resetFields();
      setError(null);
      if (kind === 'risk_accept') {
        form.setFieldsValue({ expiresAt: dayjs().add(RISK_ACCEPTANCE_DEFAULT_DAYS, 'day') });
      }
    }
  }, [form, request, kind]);

  const handleOk = async (): Promise<void> => {
    if (!request) return;
    let values: DispositionValues;
    try {
      values = await form.validateFields();
    } catch {
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const result = await onSubmit(request, values);
      if (result.ok) {
        onClose();
      } else {
        setError(result.text);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const sampleRows = useMemo(() => rows.slice(0, BATCH_SAMPLE_SIZE), [rows]);

  return (
    <Modal
      open={request !== null}
      destroyOnHidden
      title={TITLES[kind]}
      okText={okTextFor(kind, rows.length)}
      okButtonProps={{
        danger: isFalsePositive || kind === 'mark_fixed' || kind === 'reopen' || kind === 'revert',
        disabled: assignableUnavailable && (kind === 'assign' || kind === 'confirm_assign' || kind === 'batch_confirm'),
      }}
      confirmLoading={submitting}
      onOk={() => void handleOk()}
      onCancel={onClose}
      width={560}
      zIndex={1010}
    >
      <Form form={form} layout="vertical" style={{ marginTop: 8 }}>
        <Targets rows={rows} />
        {kind === 'confirm_assign' && (
          <AlertBox type="info">将这条漏洞的处理状态改为「已确认」。负责人与截止日期可以留空，稍后在行内指派。</AlertBox>
        )}
        {kind === 'batch_confirm' && (
          <AlertBox type="info">将所选漏洞的处理状态改为「已确认」。确认后进入「待通报」。</AlertBox>
        )}
        {kind === 'ignore' && <AlertBox type="info">已忽略的漏洞不再出现在待处理分组里，但台账保留记录。</AlertBox>}
        {kind === 'batch_ignore' && (
          <AlertBox type="warning">将把 {rows.length} 条全部标为已忽略。已忽略的漏洞不再出现在待处理分组里，但台账保留记录。</AlertBox>
        )}
        {kind === 'notify' && <AlertBox type="info">{NOTIFY_TIP}</AlertBox>}
        {kind === 'batch_retest' && <AlertBox type="info">{RETEST_TIP}</AlertBox>}
        {kind === 'reopen' && <AlertBox type="warning">重开后处理状态回到「待处理」，需要重新确认。</AlertBox>}
        {kind === 'revert' && <AlertBox type="warning">撤销后处理状态回到「待处理」，并记一条流水。</AlertBox>}
        {kind === 'dissent_ai' && <AlertBox type="info">不认同只记一条流水，不改处理状态；AI 结论原样保留，供后续复核。</AlertBox>}
        {kind === 'mark_fixed' && <AlertBox type="warning">{MARK_FIXED_WARNING}。只有确认代码确已修复时才使用，处理后带「未经复测」标记。</AlertBox>}
        {kind === 'risk_accept' && <AlertBox type="warning">{RISK_ACCEPTANCE_TIP}。</AlertBox>}
        {kind === 'retest' && <AlertBox type="info">{RETEST_TIP}。</AlertBox>}
        {isFalsePositive && <AlertBox type="warning">{FALSE_POSITIVE_GATE_TEXT}</AlertBox>}

        {isFalsePositive && (
          <>
            <Form.Item label="预设理由" name="preset">
              <Select
                placeholder="选择一条预设理由填入下方，或直接自行填写"
                options={FALSE_POSITIVE_PRESET_REASONS.map((value) => ({ value, label: value }))}
                onChange={(value: string) => {
                  // 已有自定义理由时不覆盖；当前理由本身是预设时允许换选
                  const current = (form.getFieldValue('reason') as string | undefined) ?? '';
                  if (!current.trim() || (FALSE_POSITIVE_PRESET_REASONS as readonly string[]).includes(current.trim())) {
                    form.setFieldValue('reason', value);
                  }
                }}
              />
            </Form.Item>
            <Form.Item label="理由（必填）" name="reason" rules={reasonRules}>
              <Input.TextArea rows={3} maxLength={REASON_MAX_LENGTH} showCount placeholder="例如：该入口仅在单元测试中调用，生产配置未启用" />
            </Form.Item>
          </>
        )}
        {kind === 'reopen' && (
          <Form.Item label="重开理由（必填）" name="reason" rules={reasonRules}>
            <Input.TextArea rows={3} maxLength={REASON_MAX_LENGTH} showCount placeholder="例如：复测后仍可复现" />
          </Form.Item>
        )}
        {kind === 'batch_ignore' && (
          <Form.Item label="理由（必填）" name="reason" rules={plainReasonRules}>
            <Input.TextArea rows={3} maxLength={REASON_MAX_LENGTH} showCount placeholder="例如：仅在离线环境使用的工具类，不处理" />
          </Form.Item>
        )}
        {kind === 'batch_retest' && (
          <Form.Item label="说明（可选）" name="remark">
            <Input.TextArea rows={2} maxLength={REASON_MAX_LENGTH} showCount placeholder="例如：修复提交 abc123，请按增量扫描复测" />
          </Form.Item>
        )}
        {kind === 'mark_fixed' && (
          <Form.Item label="理由（必填）" name="reason" rules={reasonRules}>
            <Input.TextArea rows={3} maxLength={REASON_MAX_LENGTH} showCount placeholder="写明依据，例如已核对提交记录与修复版本" />
          </Form.Item>
        )}
        {kind === 'dissent_ai' && (
          <Form.Item label="理由（必填）" name="reason" rules={reasonRules}>
            <Input.TextArea rows={3} maxLength={REASON_MAX_LENGTH} showCount placeholder="说明你为什么不认同这条 AI 结论" />
          </Form.Item>
        )}
        {kind === 'retest' && (
          <Form.Item label="说明（可选）" name="remark">
            <Input.TextArea rows={2} maxLength={REASON_MAX_LENGTH} showCount placeholder="例如：修复提交 abc123，请按增量扫描复测" />
          </Form.Item>
        )}
        {kind === 'ignore' && (
          <Form.Item label="备注（可选）" name="remark">
            <Input.TextArea rows={2} maxLength={REASON_MAX_LENGTH} showCount />
          </Form.Item>
        )}

        {needsAssign && (
          <>
            {assignableUnavailable && (
              <AlertBox type="warning">可指派用户列表暂不可用（服务端尚未提供该接口或没有权限），暂时无法提交指派。</AlertBox>
            )}
            <Form.Item
              label={assignRequired ? '负责人' : '负责人（可选）'}
              name="assigneeUserId"
              rules={assignRequired ? [{ required: true, message: '请选择负责人' }] : undefined}
            >
              <Select
                showSearch
                optionFilterProp="label"
                placeholder={assignableUsers.length > 0 ? '搜索并选择负责人' : '暂无可指派用户'}
                options={assignableUsers.map((user) => ({
                  value: user.id,
                  label: user.displayName ? `${user.displayName}（${user.username}）` : user.username,
                }))}
              />
            </Form.Item>
            <Form.Item label="截止日期（可选）" name="dueDate">
              <DatePicker style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item label="备注（可选）" name="remark">
              <Input.TextArea rows={2} maxLength={REASON_MAX_LENGTH} showCount />
            </Form.Item>
          </>
        )}

        {kind === 'risk_accept' && (
          <>
            <Form.Item
              label="到期日"
              name="expiresAt"
              rules={[{ required: true, message: '请选择到期日' }]}
              extra={`默认 ${RISK_ACCEPTANCE_DEFAULT_DAYS} 天；到期后自动重开为待处理`}
            >
              <DatePicker style={{ width: '100%' }} disabledDate={(current) => current.isBefore(dayjs(), 'day')} />
            </Form.Item>
            <Form.Item label="理由或审批单号（必填）" name="justification" rules={[{ required: true, whitespace: true, message: '请填写理由或审批单号' }]}>
              <Input.TextArea rows={2} maxLength={REASON_MAX_LENGTH} showCount />
            </Form.Item>
          </>
        )}

        {kind === 'batch_false_positive' && (
          <>
            <AlertBox type="warning">
              将把 {rows.length} 条全部标为误报。批量操作影响面大，建议先抽前 {sampleRows.length} 条逐条核对。
            </AlertBox>
            <Space style={{ marginTop: 8 }}>
              <Button onClick={() => onSample(sampleRows)}>先抽 {sampleRows.length} 条核对</Button>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                逐条打开证据，看完再决定
              </Typography.Text>
            </Space>
            <Form.Item
              name="confirmed"
              valuePropName="checked"
              rules={[{ validator: (_, value: boolean) => (value ? Promise.resolve() : Promise.reject(new Error('请先核对，再勾选确认'))) }]}
              style={{ marginTop: 12, marginBottom: 0 }}
            >
              <Checkbox>我已逐条或抽样核对，确认将这 {rows.length} 条标为误报</Checkbox>
            </Form.Item>
          </>
        )}
        {kind === 'batch_ignore' && (
          <Form.Item
            name="confirmed"
            valuePropName="checked"
            rules={[{ validator: (_, value: boolean) => (value ? Promise.resolve() : Promise.reject(new Error('请勾选确认'))) }]}
            style={{ marginTop: 12, marginBottom: 0 }}
          >
            <Checkbox>我确认将这 {rows.length} 条标为已忽略，理由如上</Checkbox>
          </Form.Item>
        )}
        {kind === 'mark_fixed' && (
          <Form.Item
            name="confirmed"
            valuePropName="checked"
            rules={[{ validator: (_, value: boolean) => (value ? Promise.resolve() : Promise.reject(new Error('请勾选确认'))) }]}
            style={{ marginTop: 12, marginBottom: 0 }}
          >
            <Checkbox>我知道这会未经扫描验证直接标记为已修复，建议改为发起复测</Checkbox>
          </Form.Item>
        )}
        {error && <AlertBox type="error">{error}</AlertBox>}
      </Form>
    </Modal>
  );
};

export default DispositionModal;
