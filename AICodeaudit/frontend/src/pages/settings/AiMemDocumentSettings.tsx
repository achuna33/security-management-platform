import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Input,
  Popconfirm,
  Row,
  Space,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd';
import type { UploadRequestOption } from '@rc-component/upload/lib/interface';
import {
  DownloadOutlined,
  ReloadOutlined,
  SaveOutlined,
  UndoOutlined,
  UploadOutlined,
} from '@ant-design/icons';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { get, getToken, post, postForm, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Text, Paragraph } = Typography;
const { TextArea } = Input;

interface DocumentSummary {
  id: string;
  name: string;
  kind: string;
  location: string;
  description: string;
  overridden: boolean;
  contentChars: number;
}

interface DocumentDetail extends DocumentSummary {
  content: string;
}

const KIND_COLOR: Record<string, string> = {
  SKILL: 'geekblue',
  PLAYBOOK: 'purple',
  REFERENCE: 'default',
};

const AiMemDocumentSettings: React.FC = () => {
  const tokens = useThemeTokens();
  const [list, setList] = useState<DocumentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>('security-audit');
  const [detail, setDetail] = useState<DocumentDetail | null>(null);
  const [draft, setDraft] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [importForce, setImportForce] = useState(false);

  const dirty = Boolean(detail && draft !== (detail.content || ''));

  const loadList = useCallback(async (keepId?: string) => {
    const resp = await get<{ success: boolean; documents: DocumentSummary[] }>(
      '/api/analysis/ai-mem/documents',
    );
    const documents = resp.documents ?? [];
    setList(documents);
    const nextId = keepId && documents.some((item) => item.id === keepId)
      ? keepId
      : (documents[0]?.id || 'security-audit');
    setSelectedId(nextId);
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    setLoading(true);
    try {
      const resp = await get<{ success: boolean; document: DocumentDetail }>(
        `/api/analysis/ai-mem/documents/${encodeURIComponent(id)}`,
      );
      setDetail(resp.document);
      setDraft(resp.document?.content || '');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载文档失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadList().catch((err) => {
      message.error(err instanceof Error ? err.message : '加载文档列表失败');
    });
  }, [loadList]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    }
  }, [selectedId, loadDetail]);

  const save = async () => {
    if (!selectedId) return;
    setSaving(true);
    try {
      const resp = await put<{ success: boolean; document: DocumentDetail; message?: string }>(
        `/api/analysis/ai-mem/documents/${encodeURIComponent(selectedId)}`,
        { content: draft },
      );
      setDetail(resp.document);
      setDraft(resp.document?.content || draft);
      toastSettingsSuccess('ai-mem-docs', 'save', resp.message || '已保存');
      await loadList(selectedId);
    } catch (err) {
      toastSettingsError('ai-mem-docs', 'save', err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    if (!selectedId) return;
    setSaving(true);
    try {
      const resp = await post<{ success: boolean; document: DocumentDetail; message?: string }>(
        `/api/analysis/ai-mem/documents/${encodeURIComponent(selectedId)}/reset`,
        {},
      );
      setDetail(resp.document);
      setDraft(resp.document?.content || '');
      toastSettingsSuccess('ai-mem-docs', 'restore-default', resp.message || '已还原内置');
      await loadList(selectedId);
    } catch (err) {
      toastSettingsError('ai-mem-docs', 'restore-default', err instanceof Error ? err.message : '还原失败');
    } finally {
      setSaving(false);
    }
  };

  const exportZip = async () => {
    try {
      const response = await fetch('/api/analysis/ai-mem/documents/export', {
        headers: { Authorization: `Bearer ${getToken() || ''}` },
      });
      if (!response.ok) {
        throw new Error('导出失败');
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'ai-audit-engine-docs.zip';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '导出失败');
    }
  };

  const customUpload = async (options: UploadRequestOption) => {
    const formData = new FormData();
    formData.append('file', options.file as File);
    try {
      const resp = await postForm<{ success: boolean; message?: string }>(
        `/api/analysis/ai-mem/documents/import?force=${importForce}`,
        formData,
      );
      if (resp.success) {
        toastSettingsSuccess('ai-mem-docs', 'import', resp.message || '导入成功');
        await loadList(selectedId);
        await loadDetail(selectedId);
      } else {
        toastSettingsError('ai-mem-docs', 'import', resp.message || '导入失败');
      }
    } catch (err) {
      toastSettingsError('ai-mem-docs', 'import', err instanceof Error ? err.message : '导入失败');
    }
  };

  const selected = useMemo(
    () => list.find((item) => item.id === selectedId) || detail,
    [list, selectedId, detail],
  );

  return (
    <Card
      title="巡检 Skill / Playbook 文档"
      extra={
        <Space wrap>
          <Button icon={<ReloadOutlined />} onClick={() => void loadDetail(selectedId)} loading={loading}>
            刷新
          </Button>
          <Button icon={<DownloadOutlined />} onClick={() => void exportZip()}>
            导出 ZIP
          </Button>
          <Upload accept=".zip" showUploadList={false} customRequest={customUpload}>
            <Button icon={<UploadOutlined />}>导入 ZIP</Button>
          </Upload>
          <Button
            type={importForce ? 'primary' : 'default'}
            onClick={() => setImportForce((prev) => !prev)}
          >
            {importForce ? '导入覆盖：开' : '导入覆盖：关'}
          </Button>
        </Space>
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 12 }}>
        在线预览和修改 AI 巡检引擎使用的 Skill / Playbook。保存后写入
        <Text code>config/ai-audit-engine/</Text>
        ，立即对后续扫描生效；还原会删除覆盖并回到内置版本。
      </Paragraph>

      <Row gutter={16}>
        <Col xs={24} md={7}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {list.map((item) => (
              <Button
                key={item.id}
                type={item.id === selectedId ? 'primary' : 'default'}
                onClick={() => {
                  if (dirty && !window.confirm('当前修改未保存，确定切换？')) {
                    return;
                  }
                  setSelectedId(item.id);
                }}
                style={{ textAlign: 'left', height: 'auto', padding: '8px 12px' }}
              >
                <Space direction="vertical" size={0} style={{ width: '100%' }}>
                  <Space wrap size={4}>
                    <Text strong style={{ color: 'inherit' }}>{item.name}</Text>
                    <Tag color={KIND_COLOR[item.kind] || 'default'}>{item.kind}</Tag>
                    {item.overridden ? <Tag color="orange">已覆盖</Tag> : <Tag>内置</Tag>}
                  </Space>
                  <Text type="secondary" style={{ fontSize: 12, whiteSpace: 'normal' }}>
                    {item.id} · {item.contentChars} 字
                  </Text>
                </Space>
              </Button>
            ))}
          </div>
        </Col>
        <Col xs={24} md={17}>
          {selected ? (
            <Space direction="vertical" size={12} style={{ width: '100%' }}>
              <Space wrap>
                <Text strong>{selected.name}</Text>
                <Text code>{selected.location}</Text>
                {detail?.overridden ? <Tag color="orange">磁盘覆盖</Tag> : <Tag>内置</Tag>}
                {dirty ? <Tag color="red">未保存</Tag> : null}
              </Space>
              <Text type="secondary">{selected.description}</Text>
              <Space>
                <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void save()}>
                  保存覆盖
                </Button>
                <Popconfirm title="还原为内置文档？" onConfirm={() => void reset()}>
                  <Button icon={<UndoOutlined />} loading={saving} disabled={!detail?.overridden && !dirty}>
                    还原内置
                  </Button>
                </Popconfirm>
              </Space>
              <Row gutter={12}>
                <Col xs={24} lg={12}>
                  <Text type="secondary">编辑</Text>
                  <TextArea
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    autoSize={{ minRows: 18, maxRows: 28 }}
                    style={{
                      marginTop: 8,
                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                      fontSize: 13,
                    }}
                  />
                </Col>
                <Col xs={24} lg={12}>
                  <Text type="secondary">预览</Text>
                  <div
                    style={{
                      marginTop: 8,
                      padding: 12,
                      minHeight: 360,
                      maxHeight: 620,
                      overflow: 'auto',
                      border: `1px solid ${tokens.color.border.subtle}`,
                      borderRadius: tokens.radius.sm,
                      background: tokens.color.bg.muted,
                    }}
                  >
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>{draft || '*空文档*'}</ReactMarkdown>
                  </div>
                </Col>
              </Row>
            </Space>
          ) : (
            <Alert type="info" message="请选择左侧文档" />
          )}
        </Col>
      </Row>
    </Card>
  );
};

export default AiMemDocumentSettings;
