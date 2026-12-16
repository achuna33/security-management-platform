import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Checkbox, DatePicker, Form, Input, Modal, Select, Space, Typography } from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { getAssignableUsers } from '../../../api/findings';
import type { AssignableUser } from '../../../types/finding';
import {
  REASON_MAX_LENGTH,
  addDaysIsoDate,
  hasLinkedFinding,
  isInputSourceClosureReason,
  type DispositionKind,
} from './dispositionModel';
import { FALSE_POSITIVE_PRESET_REASONS } from '../dispositionPresets';
import { INPUT_SOURCE_CLOSURE_ERROR, dispositionFormConfig } from './dispositionForm';
import { describeSubmitError } from './submitError';
import type { DispositionFormValues, DispositionRequest } from './useFindingDisposition';

const { Text } = Typography;

type BodyProps = {
  request: DispositionRequest;
  projectId?: string | null;
  canUpdate: boolean;
  riskAcceptanceDefaultDays: number;
  onSubmit: (values: DispositionFormValues) => Promise<void>;
  onClose: () => void;
};

const toDateProps = (value?: string | null) => ({ value: value ? dayjs(value) : undefined });
const fromDate = (value?: Dayjs | null) => (value ? value.format('YYYY-MM-DD') : undefined);

/** 弹窗正文：按 request 的 key 重建，表单、提交态与错误都随每次打开重置。 */
const DispositionFormBody: React.FC<BodyProps> = ({
  request,
  projectId,
  canUpdate,
  riskAcceptanceDefaultDays,
  onSubmit,
  onClose,
}) => {
  const [form] = Form.useForm<DispositionFormValues>();
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [users, setUsers] = useState<AssignableUser[] | null>(null);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);

  const kind: DispositionKind = request.kind;
  const linked = hasLinkedFinding(request.record.findingId);
  const config = useMemo(() => dispositionFormConfig(kind, !linked), [kind, linked]);
  const needsUsers = linked && config.needAssignee !== 'none' && !!projectId;

  useEffect(() => {
    if (!needsUsers) return;
    let cancelled = false;
    void getAssignableUsers(projectId as string)
      .then((list) => {
        if (!cancelled) setUsers(Array.isArray(list) ? list : []);
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setUsers([]);
          setUsersError(describeSubmitError(err, '可指派用户加载失败'));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [needsUsers, projectId]);

  const handleFinish = async (values: DispositionFormValues) => {
    setSubmitting(true);
    setError(null);
    try {
      await onSubmit({ ...values, remark: (values.remark ?? '').trim() });
      onClose();
    } catch (err) {
      // 失败保留弹窗并显示后端 message；403 一律写成「没有处置权限」
      setError(describeSubmitError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const hasRemark = kind !== 'accept_suggestion';
  const userOptions = (users ?? []).map((user) => ({
    value: user.id,
    label: user.displayName ? `${user.displayName}（${user.username}）` : user.username,
  }));

  return (
    <Form<DispositionFormValues>
      form={form}
      layout="vertical"
      requiredMark={false}
      initialValues={{
        statusExpiresAt:
          config.needExpiry === 'required' ? addDaysIsoDate(riskAcceptanceDefaultDays) : undefined,
      }}
      onFinish={(values) => void handleFinish(values)}
    >
      <Text type="secondary" style={{ display: 'block', fontSize: 12, marginBottom: 12 }}>
        结果：{config.resultText}
      </Text>

      {config.warning && (
        <Alert type="warning" showIcon title={config.warning} style={{ marginBottom: 12, whiteSpace: 'pre-line' }} />
      )}

      {config.needAssignee !== 'none' && (
        <Form.Item
          name="assigneeUserId"
          label="负责人"
          rules={config.needAssignee === 'required' ? [{ required: true, message: '请选择负责人' }] : undefined}
          extra={config.needAssignee === 'required' ? undefined : '可留空，稍后再指派'}
        >
          <Select
            showSearch
            allowClear
            optionFilterProp="label"
            loading={users === null}
            options={userOptions}
            notFoundContent={usersError ?? '暂无可指派用户'}
            placeholder={config.needAssignee === 'required' ? '选择负责人' : '选择负责人（可选）'}
          />
        </Form.Item>
      )}

      {config.needDueDate && (
        <Form.Item
          name="dueDate"
          label="截止日期（可选）"
          getValueProps={(value?: string) => toDateProps(value)}
          normalize={(value?: Dayjs | null) => fromDate(value)}
        >
          <DatePicker style={{ width: '100%' }} />
        </Form.Item>
      )}

      {config.needExpiry !== 'none' && (
        <Form.Item
          name="statusExpiresAt"
          label={config.needExpiry === 'required' ? '到期日' : '到期日（可选）'}
          rules={config.needExpiry === 'required' ? [{ required: true, message: '请选择到期日' }] : undefined}
          extra={
            config.needExpiry === 'required'
              ? `默认今天 + ${riskAcceptanceDefaultDays} 天（可在项目处置策略里调整）`
              : '到期后自动回到待处理（由后端执行）'
          }
          getValueProps={(value?: string) => toDateProps(value)}
          normalize={(value?: Dayjs | null) => fromDate(value)}
        >
          <DatePicker
            style={{ width: '100%' }}
            disabledDate={(date) => date.isBefore(dayjs(), 'day')}
          />
        </Form.Item>
      )}

      {config.reasonPreset && (
        <Form.Item label="预设理由" style={{ marginBottom: 8 }}>
          <Select
            allowClear
            aria-label="预设理由"
            placeholder="选择一条预设理由填入下方，或直接自行填写"
            options={FALSE_POSITIVE_PRESET_REASONS.map((preset) => ({ value: preset, label: preset }))}
            onChange={(value?: string) => {
              if (value) form.setFieldValue('remark', value);
            }}
          />
        </Form.Item>
      )}

      {hasRemark && (
        <Form.Item
          name="remark"
          label={config.remarkLabel}
          rules={[
            { required: config.remarkRequired, message: `请填写${config.remarkLabel}` },
            { max: REASON_MAX_LENGTH, message: `不超过 ${REASON_MAX_LENGTH} 字` },
            ...(kind === 'false_positive'
              ? [
                  {
                    validator: (_rule: unknown, value?: string) =>
                      value && isInputSourceClosureReason(value)
                        ? Promise.reject(new Error(INPUT_SOURCE_CLOSURE_ERROR))
                        : Promise.resolve(),
                  },
                ]
              : []),
          ]}
        >
          <Input.TextArea
            rows={3}
            maxLength={REASON_MAX_LENGTH}
            showCount
            placeholder={config.remarkPlaceholder}
          />
        </Form.Item>
      )}

      {config.doubleConfirm && (
        <Checkbox
          checked={confirmed}
          onChange={(event) => setConfirmed(event.target.checked)}
          style={{ marginTop: 4, fontSize: 12 }}
        >
          {config.doubleConfirm}
        </Checkbox>
      )}

      {!canUpdate && (
        <Alert type="warning" showIcon title="没有处置权限" style={{ marginTop: 12 }} />
      )}

      {error && <Alert type="error" showIcon title={error} style={{ marginTop: 12 }} />}

      <Space style={{ marginTop: 16, width: '100%', justifyContent: 'flex-end' }}>
        <Button onClick={onClose} disabled={submitting}>
          取消
        </Button>
        <Button
          type="primary"
          loading={submitting}
          disabled={!canUpdate || (!!config.doubleConfirm && !confirmed)}
          onClick={() => form.submit()}
        >
          {config.okText}
        </Button>
      </Space>
    </Form>
  );
};

type DispositionModalProps = {
  /** 为空即关闭 */
  request: DispositionRequest | null;
  projectId?: string | null;
  canUpdate: boolean;
  /** 风险接受到期默认天数（ops-metrics 的 policy；缺省 90） */
  riskAcceptanceDefaultDays: number;
  onSubmit: (request: DispositionRequest, values: DispositionFormValues) => Promise<void>;
  onClose: () => void;
};

/**
 * 处置弹窗：一个组件按 kind 切换（确认并指派 / 误报 / 已忽略 / 风险接受 / 指派 / 发起复测 /
 * 确认已修复 / 仍在 / 不认同 AI / 标记已修复（未经复测）/ 重开）。
 * 提交中禁用按钮；成功后关闭；失败保留弹窗并显示后端 message（403 显示「没有处置权限」）。
 */
const DispositionModal: React.FC<DispositionModalProps> = ({
  request,
  projectId,
  canUpdate,
  riskAcceptanceDefaultDays,
  onSubmit,
  onClose,
}) => (
  <Modal
    open={request != null}
    onCancel={onClose}
    footer={null}
    destroyOnHidden
    width={560}
    maskClosable={false}
    title={request ? dispositionFormConfig(request.kind, !hasLinkedFinding(request.record.findingId)).title : ''}
  >
    {request && (
      <DispositionFormBody
        key={`${request.kind}-${request.nonce}`}
        request={request}
        projectId={projectId}
        canUpdate={canUpdate}
        riskAcceptanceDefaultDays={riskAcceptanceDefaultDays}
        onSubmit={(values) => onSubmit(request, values)}
        onClose={onClose}
      />
    )}
  </Modal>
);

export default DispositionModal;
