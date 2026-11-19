import { useEffect, useState } from 'react';
import { Alert, Button, Modal, Spin, Typography } from 'antd';
import { get } from '../../utils/api';

type SourceResponse = { content: string; sourceVerified: boolean; displayOnly: boolean };

export default function AuditEvidenceSourceButton({ planId, assessmentId, receiptId, file, snapshotId }: {
  planId: number; assessmentId: number; receiptId: string; file: string; snapshotId: number;
}) {
  const [open, setOpen] = useState(false);
  const [source, setSource] = useState<SourceResponse | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!open) return;
    let active = true;
    setSource(null);
    setError(false);
    void get<SourceResponse>(`/api/ai-audit/plans/${planId}/assessments/${assessmentId}/evidence/${encodeURIComponent(receiptId)}/source`)
      .then((response) => {
        if (active) {
          if (response.sourceVerified !== true || response.displayOnly !== true || typeof response.content !== 'string') setError(true);
          else setSource(response);
        }
      })
      .catch(() => { if (active) setError(true); });
    return () => { active = false; };
  }, [open, planId, assessmentId, receiptId]);
  return <>
    <Button size="small" onClick={() => setOpen(true)}>查看快照原始送达片段</Button>
    <Modal open={open} onCancel={() => setOpen(false)} footer={null} width={900}
      title={`快照 ${snapshotId} · ${file} · 原始送达片段`}>
      <Typography.Paragraph type="secondary">仅展示该回执实际送达的范围，不回退到当前项目源码，也不补充新的覆盖证明。</Typography.Paragraph>
      {error ? <Alert type="error" title="源码读取失败或回执不匹配，未替换为当前项目源码" />
        : source ? <pre style={{ whiteSpace: 'pre-wrap', overflow: 'auto', maxHeight: '60vh' }}>{source.content}</pre> : <Spin />}
    </Modal>
  </>;
}
