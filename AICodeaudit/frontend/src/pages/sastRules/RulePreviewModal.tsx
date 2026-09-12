/**
 * 规则试跑结果弹窗（JavaDeep / GoDeep preview）：
 * verdict 统计标签 + findings 表格，verdict 展示复用 verdictDisplay 工具。
 */
import React from 'react';
import { Empty, Input, Modal, Space, Table, Tag, Tooltip, Typography } from 'antd';
import { VERDICT_META, resolveFindingVerdict } from '../../utils/verdictDisplay';
import type { RulePreviewFinding, RulePreviewResponse } from '../../types/sastRule';

const { Paragraph, Text } = Typography;
const { TextArea } = Input;

interface RulePreviewModalProps {
  open: boolean;
  variant: 'java' | 'go';
  result: RulePreviewResponse | null;
  onClose: () => void;
}

const RulePreviewModal: React.FC<RulePreviewModalProps> = ({ open, variant, result, onClose }) => {
  const findings = Array.isArray(result?.findings) ? (result?.findings as RulePreviewFinding[]) : [];

  return (
    <Modal
      title={`${variant === 'java' ? 'JavaDeep' : 'Go'} 规则试跑结果`}
      open={open}
      onCancel={onClose}
      footer={null}
      width={900}
    >
      {result ? (
        <>
          <Space wrap style={{ marginBottom: 16 }}>
            <Tag color={result.success ? 'green' : 'red'}>{result.success ? '完成' : '失败'}</Tag>
            <Tag color="blue">命中 {result.findingCount || 0}</Tag>
            <Tag color={VERDICT_META.PROVEN.color}>已证明 {result.provenFindingCount || 0}</Tag>
            <Tag color={VERDICT_META.CANDIDATE.color}>候选 {result.candidateFindingCount || 0}</Tag>
            {result.rulePackVersion && <Text code>{result.rulePackVersion}</Text>}
          </Space>
          {result.message && (
            <Paragraph type={result.success ? undefined : 'danger'}>{result.message}</Paragraph>
          )}
          {variant === 'go' && Array.isArray(result.warnings) && result.warnings.length > 0 && (
            <Paragraph type="warning" style={{ whiteSpace: 'pre-wrap' }}>
              {result.warnings.map((w) => `[${w.code || 'WARNING'}] ${w.message || ''}`).join('\n')}
            </Paragraph>
          )}
          <Table<RulePreviewFinding>
            rowKey={(record, idx) => `${record.file}-${record.line}-${idx}`}
            size="small"
            pagination={{ pageSize: 5 }}
            dataSource={findings}
            columns={[
              {
                title: '状态',
                dataIndex: 'proofStatus',
                key: 'proofStatus',
                width: 90,
                render: (value: string) => {
                  const meta = VERDICT_META[resolveFindingVerdict(value || 'CANDIDATE')];
                  return (
                    <Tag color={meta.color} title={meta.description}>
                      {meta.label}
                    </Tag>
                  );
                },
              },
              {
                title: '位置',
                key: 'location',
                width: 180,
                render: (_, record) => `${record.file || '-'}:${record.line || '-'}`,
              },
              {
                title: '方法',
                dataIndex: 'methodName',
                key: 'methodName',
                width: 140,
              },
              ...(variant === 'java'
                ? [
                    {
                      title: '代码片段',
                      dataIndex: 'snippet',
                      key: 'snippet',
                      render: (text: string) => <Text code>{text}</Text>,
                    },
                  ]
                : [
                    {
                      title: '说明',
                      dataIndex: 'description',
                      key: 'description',
                      ellipsis: true,
                      render: (text: string) => (
                        <Tooltip title={text}>
                          <Text type="secondary">{text}</Text>
                        </Tooltip>
                      ),
                    },
                  ]),
            ]}
            expandable={{
              expandedRowRender: (record) => (
                <div>
                  {variant === 'java' ? (
                    <>
                      {record.sourceContext && <Paragraph>Source: {record.sourceContext}</Paragraph>}
                      {record.relationship && (
                        <Paragraph>
                          Flow: <Text code>{record.relationship}</Text>
                        </Paragraph>
                      )}
                      {Array.isArray(record.dataFlowEvidence) && record.dataFlowEvidence.length > 0 && (
                        <TextArea
                          value={JSON.stringify(record.dataFlowEvidence, null, 2)}
                          autoSize={{ minRows: 4, maxRows: 12 }}
                          readOnly
                        />
                      )}
                    </>
                  ) : (
                    <>
                      {record.title && (
                        <Paragraph>
                          规则: <Text code>{record.ruleCode}</Text> {record.title}
                        </Paragraph>
                      )}
                      {Array.isArray(record.evidence) && record.evidence.length > 0 && (
                        <TextArea
                          value={JSON.stringify(record.evidence, null, 2)}
                          autoSize={{ minRows: 4, maxRows: 12 }}
                          readOnly
                        />
                      )}
                    </>
                  )}
                </div>
              ),
            }}
          />
        </>
      ) : (
        <Empty description="暂无试跑结果" />
      )}
    </Modal>
  );
};

export default RulePreviewModal;
