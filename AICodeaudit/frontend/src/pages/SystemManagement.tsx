import React, { useState, useEffect } from 'react';
import {
  Table,
  Button,
  Modal,
  Form,
  Input,
  Select,
  Alert,
  Tag,
  Typography,
  Space,
  Card,
  Spin,
  message,
  Switch,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined, EditOutlined, DeleteOutlined, FilterOutlined, SyncOutlined, LinkOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get, post, put, del, patch } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;
const { Option } = Select;

interface BusinessLineOption {
  id: number;
  name: string;
}

interface System {
  id: number;
  systemName: string;
  systemShortName: string;
  businessLineId: number;
  businessLine: string;
  systemOwner: string;
  createTime: string;
  updateTime: string;
}

interface ProjectLite {
  id: number;
  systemId: number;
}

interface SystemMappingInfo {
  sastSystemId: number;
  vulnOpsSystemId?: number;
  status: string;
  syncEnabled?: boolean;
  lastSyncAt?: string;
  lastSyncError?: string;
  matchScore?: number;
}

interface SyncBatchResult {
  total: number;
  synced: number;
  failed: number;
  skipped: number;
  errors: string[];
}

interface MappingSuggestion {
  sastSystemId: number;
  sastSystemName: string;
  suggestedVulnOpsSystemId?: number;
  suggestedSystemName?: string;
  matchScore?: number;
  matchBasis?: string;
  alreadyMapped: boolean;
}

const SystemManagement: React.FC = () => {
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();

  const [systems, setSystems] = useState<System[]>([]);
  const [businessLines, setBusinessLines] = useState<BusinessLineOption[]>([]);
  const [projectCountBySystem, setProjectCountBySystem] = useState<Record<number, number>>({});
  const [mappingBySystemId, setMappingBySystemId] = useState<Record<number, SystemMappingInfo>>({});
  const [vulnOpsConfigured, setVulnOpsConfigured] = useState(false);
  const [syncingAll, setSyncingAll] = useState(false);
  const [syncingSystemId, setSyncingSystemId] = useState<number | null>(null);
  const [openSyncModal, setOpenSyncModal] = useState(false);
  const [syncSuggestions, setSyncSuggestions] = useState<MappingSuggestion[]>([]);
  const [loadingSuggestions, setLoadingSuggestions] = useState(false);
  const [confirmingSystemId, setConfirmingSystemId] = useState<number | null>(null);
  const [updatingSyncEnabledId, setUpdatingSyncEnabledId] = useState<number | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [openDialog, setOpenDialog] = useState<boolean>(false);
  const [openSearchDialog, setOpenSearchDialog] = useState<boolean>(false);
  const [editingSystem, setEditingSystem] = useState<System | null>(null);
  const [formData, setFormData] = useState({
    systemName: '',
    systemShortName: '',
    businessLineId: '' as number | '',
    systemOwner: '',
  });
  const [searchParams, setSearchParams] = useState({
    systemName: '',
    systemShortName: '',
    systemOwner: '',
    businessLineId: '' as number | '',
  });

  const fetchBusinessLines = async () => {
    try {
      const data = await get<BusinessLineOption[]>('/api/business-lines');
      setBusinessLines(data);
    } catch {
      setBusinessLines([]);
    }
  };

  const fetchMappings = async () => {
    try {
      const [statusData, mappingsData] = await Promise.all([
        get<{ configured: boolean }>('/api/integrations/vuln-ops/system-mappings/status'),
        get<SystemMappingInfo[]>('/api/integrations/vuln-ops/system-mappings'),
      ]);
      setVulnOpsConfigured(statusData.configured);
      const map = mappingsData.reduce<Record<number, SystemMappingInfo>>((acc, item) => {
        acc[item.sastSystemId] = item;
        return acc;
      }, {});
      setMappingBySystemId(map);
    } catch {
      setVulnOpsConfigured(false);
      setMappingBySystemId({});
    }
  };

  const fetchSystems = async () => {
    setLoading(true);
    try {
      const [systemsData, projectsData] = await Promise.all([
        get<System[]>('/api/systems'),
        get<ProjectLite[]>('/api/projects'),
      ]);
      setSystems(systemsData);

      const countMap = projectsData.reduce<Record<number, number>>((acc, project) => {
        const key = Number(project.systemId);
        if (!Number.isNaN(key)) acc[key] = (acc[key] || 0) + 1;
        return acc;
      }, {});
      setProjectCountBySystem(countMap);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取系统列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBusinessLines();
    fetchSystems();
    fetchMappings();
  }, []);

  const handleSyncSystem = async (systemId: number) => {
    setSyncingSystemId(systemId);
    try {
      await post(`/api/integrations/vuln-ops/system-mappings/${systemId}/sync`, {});
      await fetchMappings();
      const systemName = systems.find((s) => s.id === systemId)?.systemName;
      message.success(
        systemName ? `「${systemName}」已同步到漏洞运营` : '系统档案同步成功'
      );
    } catch (err) {
      message.error(err instanceof Error ? err.message : '同步失败');
    } finally {
      setSyncingSystemId(null);
    }
  };

  const handleSyncAll = async () => {
    setSyncingAll(true);
    try {
      const result = await post<SyncBatchResult>('/api/integrations/vuln-ops/system-mappings/sync-all', {});
      await fetchMappings();
      if (result.failed > 0) {
        const detail = result.errors?.length ? `：${result.errors.join('；')}` : '';
        if (result.synced > 0) {
          message.warning(`同步完成：成功 ${result.synced} 个，失败 ${result.failed} 个${detail}`);
        } else {
          message.error(`同步失败：${result.failed} 个系统未能同步${detail}`);
        }
      } else if (result.synced > 0) {
        message.success(`已成功同步 ${result.synced} 个系统到漏洞运营`);
      } else if ((result.skipped ?? 0) > 0) {
        message.info(`无需同步（已跳过 ${result.skipped} 个系统）`);
      } else {
        message.info('没有需要同步的系统');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '批量同步失败');
    } finally {
      setSyncingAll(false);
    }
  };

  const handleOpenSyncSuggestions = async () => {
    setOpenSyncModal(true);
    setLoadingSuggestions(true);
    try {
      const suggestions = await get<MappingSuggestion[]>('/api/integrations/vuln-ops/system-mappings/suggestions');
      setSyncSuggestions(suggestions);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取匹配建议失败');
      setSyncSuggestions([]);
    } finally {
      setLoadingSuggestions(false);
    }
  };

  const handleConfirmMapping = async (row: MappingSuggestion) => {
    if (!row.suggestedVulnOpsSystemId) {
      message.warning('没有可确认的匹配目标');
      return;
    }
    setConfirmingSystemId(row.sastSystemId);
    try {
      await post(`/api/integrations/vuln-ops/system-mappings/${row.sastSystemId}/confirm`, {
        vulnOpsSystemId: row.suggestedVulnOpsSystemId,
        syncNow: true,
      });
      await fetchMappings();
      const suggestions = await get<MappingSuggestion[]>('/api/integrations/vuln-ops/system-mappings/suggestions');
      setSyncSuggestions(suggestions);
      message.success(`「${row.sastSystemName}」已确认匹配并同步`);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '确认匹配失败');
    } finally {
      setConfirmingSystemId(null);
    }
  };

  const handleToggleSyncEnabled = async (systemId: number, enabled: boolean) => {
    setUpdatingSyncEnabledId(systemId);
    try {
      await patch(`/api/integrations/vuln-ops/system-mappings/${systemId}/sync-enabled`, {
        syncEnabled: enabled,
      });
      await fetchMappings();
      message.success(enabled ? '已启用自动同步' : '已暂停自动同步');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '更新同步开关失败');
    } finally {
      setUpdatingSyncEnabledId(null);
    }
  };

  const renderMappingStatus = (systemId: number) => {
    const mapping = mappingBySystemId[systemId];
    if (!mapping) {
      return <Tag style={{ margin: 0 }}>未同步</Tag>;
    }
    if (mapping.status === 'confirmed') {
      return <Tag color="success" style={{ margin: 0 }}>已对齐</Tag>;
    }
    if (mapping.status === 'conflict') {
      return <Tag color="error" style={{ margin: 0 }}>冲突</Tag>;
    }
    return <Tag color="processing" style={{ margin: 0 }}>{mapping.status}</Tag>;
  };

  const handleInputChange = (e: React.ChangeEvent<any>) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
  };

  const handleSearchChange = (e: React.ChangeEvent<any>) => {
    const { name, value } = e.target;
    setSearchParams((prev) => ({ ...prev, [name]: value }));
  };

  const handleResetSearch = () => {
    setSearchParams({ systemName: '', systemShortName: '', systemOwner: '', businessLineId: '' });
  };

  const handleAddSystem = () => {
    setEditingSystem(null);
    setFormData({ systemName: '', systemShortName: '', businessLineId: '', systemOwner: '' });
    setOpenDialog(true);
  };

  const handleEditSystem = (system: System) => {
    setEditingSystem(system);
    setFormData({
      systemName: system.systemName,
      systemShortName: system.systemShortName,
      businessLineId: system.businessLineId,
      systemOwner: system.systemOwner,
    });
    setOpenDialog(true);
  };

  const handleSaveSystem = async () => {
    try {
      const payload = {
        systemName: formData.systemName,
        systemShortName: formData.systemShortName,
        systemOwner: formData.systemOwner,
        businessLineId: formData.businessLineId === '' ? null : Number(formData.businessLineId),
      };
      if (editingSystem) {
        await put(`/api/systems/${editingSystem.id}`, payload);
      } else {
        await post('/api/systems', payload);
      }
      setOpenDialog(false);
      fetchSystems();
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存系统失败');
    }
  };

  const handleDeleteSystem = async (system: System) => {
    const confirmed = window.confirm(
      `确定删除系统「${system.systemName}」吗？\n\n该操作会同时删除：\n1. 该系统下的所有项目\n2. 项目对应的漏洞信息与关联审计数据\n\n此操作不可恢复。`
    );
    if (!confirmed) return;
    try {
      await del(`/api/systems/${system.id}`);
      fetchSystems();
    } catch (err) {
      setError(err instanceof Error ? err.message : '删除系统失败');
    }
  };

  const handleEnterProjects = (system: System) => {
    navigate(`/system/${system.id}/projects`);
  };

  const filteredSystems = systems.filter((s) => {
    const matchName = s.systemName.toLowerCase().includes(searchParams.systemName.toLowerCase());
    const matchShort = s.systemShortName.toLowerCase().includes(searchParams.systemShortName.toLowerCase());
    const matchOwner = s.systemOwner.toLowerCase().includes(searchParams.systemOwner.toLowerCase());
    const matchLine =
      searchParams.businessLineId === '' ||
      s.businessLineId === Number(searchParams.businessLineId);
    return matchName && matchShort && matchOwner && matchLine;
  });

  const outlineButtonStyle: React.CSSProperties = {
    borderColor: tokens.color.border.default,
    color: tokens.color.text.secondary,
    fontSize: 12,
    height: 28,
    padding: '0 10px',
    borderRadius: tokens.radius.sm,
  };

  const dangerOutlineButtonStyle: React.CSSProperties = {
    borderColor: tokens.color.risk.high.border,
    color: tokens.color.risk.high.fg,
    fontSize: 12,
    height: 28,
    padding: '0 10px',
    borderRadius: tokens.radius.sm,
  };

  const fieldLabelStyle: React.CSSProperties = {
    fontWeight: 500,
    fontSize: 14,
    color: tokens.color.text.secondary,
    lineHeight: 1.4,
  };

  const columns: ColumnsType<System> = [
    {
      title: '系统名称',
      dataIndex: 'systemName',
      key: 'systemName',
      render: (text: string) => (
        <Text strong style={{ fontSize: 14, color: tokens.color.text.primary }}>
          {text}
        </Text>
      ),
    },
    {
      title: '系统简称',
      dataIndex: 'systemShortName',
      key: 'systemShortName',
      render: (text: string) => (
        <Text style={{ fontSize: 14, color: tokens.color.text.secondary }}>{text}</Text>
      ),
    },
    {
      title: '归属业务线',
      dataIndex: 'businessLine',
      key: 'businessLine',
      render: (text: string) => (
        <Tag
          style={{
            background: tokens.color.risk.low.bg,
            color: tokens.color.risk.low.fg,
            border: `1px solid ${tokens.color.risk.low.border}`,
            fontWeight: 500,
            fontSize: 12,
            margin: 0,
          }}
        >
          {text}
        </Tag>
      ),
    },
    {
      title: '系统负责人',
      dataIndex: 'systemOwner',
      key: 'systemOwner',
      render: (text: string) => (
        <Text style={{ fontSize: 14, color: tokens.color.text.secondary }}>{text}</Text>
      ),
    },
    {
      title: '项目数量',
      key: 'projectCount',
      render: (_: unknown, record: System) => (
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            minWidth: 28,
            padding: '2px 8px',
            borderRadius: 10,
            background: tokens.color.interactive.selectedBg,
            color: tokens.color.primary,
            fontSize: 12,
            fontWeight: 600,
          }}
        >
          {projectCountBySystem[record.id] || 0}
        </span>
      ),
    },
    {
      title: '运营对齐',
      key: 'vulnOpsMapping',
      render: (_: unknown, record: System) => renderMappingStatus(record.id),
    },
    {
      title: '自动同步',
      key: 'syncEnabled',
      render: (_: unknown, record: System) => {
        const mapping = mappingBySystemId[record.id];
        const enabled = mapping?.syncEnabled !== false;
        return (
          <Switch
            size="small"
            checked={enabled}
            disabled={!vulnOpsConfigured || updatingSyncEnabledId === record.id}
            loading={updatingSyncEnabledId === record.id}
            onChange={(checked) => handleToggleSyncEnabled(record.id, checked)}
          />
        );
      },
    },
    {
      title: '创建时间',
      dataIndex: 'createTime',
      key: 'createTime',
      render: (time: string) => (
        <Text style={{ fontSize: 13, color: tokens.color.text.secondary }}>
          {new Date(time).toLocaleString('zh-CN', { hour12: false })}
        </Text>
      ),
    },
    {
      title: '操作',
      key: 'action',
      align: 'right',
      render: (_: unknown, record: System) => (
        <Space size={6} style={{ justifyContent: 'flex-end', width: '100%' }}>
          <Button
            size="small"
            icon={<SyncOutlined />}
            loading={syncingSystemId === record.id}
            disabled={!vulnOpsConfigured}
            onClick={() => handleSyncSystem(record.id)}
            style={outlineButtonStyle}
          >
            同步
          </Button>
          <Button
            size="small"
            onClick={() => handleEnterProjects(record)}
            style={outlineButtonStyle}
          >
            进入项目
          </Button>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEditSystem(record)}
            style={outlineButtonStyle}
          >
            编辑
          </Button>
          <Button
            size="small"
            icon={<DeleteOutlined />}
            onClick={() => handleDeleteSystem(record)}
            style={dangerOutlineButtonStyle}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div
      style={{
        padding: 24,
        maxWidth: '100%',
        minHeight: '100vh',
        background: tokens.color.bg.page,
      }}
    >
      {/* 页头 */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
        <div style={ps.pageHeaderIcon}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
            <rect x="3" y="3" width="8" height="8" rx="1.5" fill={tokens.color.primary} />
            <rect x="13" y="3" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.6" />
            <rect x="3" y="13" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.6" />
            <rect x="13" y="13" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.3" />
          </svg>
        </div>
        <div>
          <Title
            level={4}
            style={{
              fontWeight: 600,
              color: tokens.color.text.primary,
              lineHeight: 1.4,
              fontSize: 18,
              margin: 0,
            }}
          >
            系统列表
          </Title>
          <Text type="secondary" style={{ fontSize: 12 }}>
            统一维护系统信息，支持检索、编辑与快速进入项目空间
          </Text>
        </div>
      </div>

      {/* 错误提示 */}
      {error && (
        <Alert
          type="error"
          message={error}
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 16 }}
        />
      )}

      {!vulnOpsConfigured && (
        <Alert
          type="warning"
          showIcon
          message="漏洞运营集成未配置"
          description={
            <span>
              同步按钮不可用。请前往{' '}
              <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={() => navigate('/settings?tab=vuln-ops')}>
                系统设置 → 漏洞运营集成
              </Button>
              {' '}配置 API 地址，并确保漏洞运营后端已启动（默认 http://127.0.0.1:8881）。
            </span>
          }
          style={{ marginBottom: 16 }}
        />
      )}

      {/* 操作栏 */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 20,
          padding: '10px 16px',
          background: tokens.color.bg.surface,
          borderRadius: tokens.radius.md,
          border: `1px solid ${tokens.color.border.subtle}`,
          boxShadow: tokens.effect.shadowSm,
        }}
      >
        <Space size={8}>
          <Tag
            style={{
              background: tokens.color.interactive.selectedBg,
              color: tokens.color.primary,
              fontWeight: 600,
              border: `1px solid ${tokens.color.interactive.selectedBorder}`,
              fontSize: 12,
              margin: 0,
            }}
          >
            共 {systems.length} 个系统
          </Tag>
          {filteredSystems.length !== systems.length && (
            <Tag
              style={{
                borderColor: tokens.color.border.default,
                color: tokens.color.text.tertiary,
                fontSize: 12,
                background: 'transparent',
                margin: 0,
              }}
            >
              筛选结果 {filteredSystems.length}
            </Tag>
          )}
        </Space>
        <Space size={8}>
          {vulnOpsConfigured && (
            <>
              <Button
                icon={<LinkOutlined />}
                onClick={handleOpenSyncSuggestions}
                size="small"
                style={outlineButtonStyle}
              >
                匹配建议
              </Button>
              <Button
                icon={<SyncOutlined />}
                loading={syncingAll}
                onClick={handleSyncAll}
                size="small"
                style={outlineButtonStyle}
              >
                同步到漏洞运营
              </Button>
            </>
          )}
          <Button
            icon={<FilterOutlined />}
            onClick={() => setOpenSearchDialog(true)}
            size="small"
            style={outlineButtonStyle}
          >
            筛选
          </Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={handleAddSystem}
            size="small"
            style={{ fontSize: 12, height: 28, borderRadius: tokens.radius.sm }}
          >
            添加系统
          </Button>
        </Space>
      </div>

      {/* 系统列表 */}
      <Card style={ps.card} styles={{ body: { padding: 0 } }}>
        <Table
          columns={columns}
          dataSource={filteredSystems}
          rowKey="id"
          loading={{
            spinning: loading,
            indicator: <Spin size="small" />,
          }}
          pagination={false}
          size="small"
          scroll={{ x: 800 }}
          locale={{ emptyText: loading ? ' ' : '暂无系统数据' }}
        />
      </Card>

      {/* 添加/编辑系统对话框 */}
      <Modal
        open={openDialog}
        onCancel={() => setOpenDialog(false)}
        width={520}
        title={
          <div>
            <div style={{ fontWeight: 600, fontSize: 16, color: tokens.color.text.primary }}>
              {editingSystem ? '编辑系统' : '添加系统'}
            </div>
            <Text type="secondary" style={{ fontSize: 13, fontWeight: 400, marginTop: 4, display: 'block' }}>
              请填写系统基础信息，保存后可进入项目进行配置与审计
            </Text>
          </div>
        }
        footer={
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              gap: 8,
              paddingTop: 12,
              borderTop: `1px solid ${tokens.color.border.subtle}`,
            }}
          >
            <Button
              onClick={() => setOpenDialog(false)}
              style={{ color: tokens.color.text.tertiary }}
            >
              取消
            </Button>
            <Button type="primary" onClick={handleSaveSystem} style={{ padding: '0 20px' }}>
              保存
            </Button>
          </div>
        }
        styles={{
          content: { borderRadius: 12, boxShadow: '0 20px 40px rgba(0,0,0,0.12)' },
          body: { padding: '20px 24px 8px' },
        }}
      >
        <Form layout="vertical" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                系统名称
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemName"
              value={formData.systemName}
              onChange={handleInputChange}
              placeholder="请输入系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                系统简称
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemShortName"
              value={formData.systemShortName}
              onChange={handleInputChange}
              placeholder="请输入系统简称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                归属业务线
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={formData.businessLineId === '' ? undefined : formData.businessLineId}
              onChange={(value) =>
                setFormData((prev) => ({ ...prev, businessLineId: value ?? '' }))
              }
              placeholder="请选择归属业务线"
              allowClear
              style={{ width: '100%' }}
            >
              {businessLines.map((line) => (
                <Option key={line.id} value={line.id}>
                  {line.name}
                </Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                系统负责人
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemOwner"
              value={formData.systemOwner}
              onChange={handleInputChange}
              placeholder="请输入系统负责人"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
        </Form>
      </Modal>

      {/* 筛选条件弹窗 */}
      <Modal
        open={openSearchDialog}
        onCancel={() => setOpenSearchDialog(false)}
        width={640}
        title={
          <span style={{ fontWeight: 600, fontSize: 16, color: tokens.color.text.primary }}>
            筛选条件
          </span>
        }
        footer={
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              gap: 8,
              paddingTop: 12,
              borderTop: `1px solid ${tokens.color.border.subtle}`,
              background: tokens.color.bg.page,
            }}
          >
            <Button onClick={handleResetSearch} style={{ color: tokens.color.text.tertiary }}>
              重置
            </Button>
            <Button type="primary" onClick={() => setOpenSearchDialog(false)}>
              完成
            </Button>
          </div>
        }
        styles={{
          content: { borderRadius: 12, boxShadow: '0 16px 32px rgba(0,0,0,0.10)' },
          body: { padding: '20px 24px 8px' },
        }}
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
            gap: 16,
          }}
        >
          <Form.Item
            label={<span style={fieldLabelStyle}>系统名称</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemName"
              value={searchParams.systemName}
              onChange={handleSearchChange}
              placeholder="请输入系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>系统简称</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemShortName"
              value={searchParams.systemShortName}
              onChange={handleSearchChange}
              placeholder="请输入系统简称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>系统负责人</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemOwner"
              value={searchParams.systemOwner}
              onChange={handleSearchChange}
              placeholder="请输入系统负责人"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>归属业务线</span>}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={searchParams.businessLineId === '' ? undefined : searchParams.businessLineId}
              onChange={(value) =>
                setSearchParams((prev) => ({ ...prev, businessLineId: value ?? '' }))
              }
              placeholder="全部业务线"
              allowClear
              style={{ width: '100%' }}
            >
              {businessLines.map((line) => (
                <Option key={line.id} value={line.id}>
                  {line.name}
                </Option>
              ))}
            </Select>
          </Form.Item>
        </div>
      </Modal>

      <Modal
        title="系统档案匹配建议"
        open={openSyncModal}
        onCancel={() => setOpenSyncModal(false)}
        footer={null}
        width={820}
      >
        <Table
          size="small"
          loading={loadingSuggestions}
          rowKey="sastSystemId"
          pagination={false}
          dataSource={syncSuggestions}
          columns={[
            { title: 'SAST 系统', dataIndex: 'sastSystemName', key: 'sastSystemName' },
            {
              title: '建议匹配',
              key: 'suggested',
              render: (_: unknown, row: MappingSuggestion) =>
                row.suggestedSystemName || (row.alreadyMapped ? '已对齐' : '无高置信匹配'),
            },
            {
              title: '得分',
              dataIndex: 'matchScore',
              key: 'matchScore',
              render: (score?: number) => (score != null ? score : '-'),
            },
            {
              title: '状态',
              key: 'status',
              render: (_: unknown, row: MappingSuggestion) =>
                row.alreadyMapped ? <Tag color="success">已对齐</Tag> : <Tag>待同步</Tag>,
            },
            {
              title: '操作',
              key: 'action',
              render: (_: unknown, row: MappingSuggestion) => {
                if (row.alreadyMapped) {
                  return <Text type="secondary">—</Text>;
                }
                if (!row.suggestedVulnOpsSystemId) {
                  return <Text type="secondary">需手动同步</Text>;
                }
                return (
                  <Button
                    size="small"
                    type="primary"
                    loading={confirmingSystemId === row.sastSystemId}
                    onClick={() => handleConfirmMapping(row)}
                  >
                    确认并同步
                  </Button>
                );
              },
            },
          ]}
        />
      </Modal>
    </div>
  );
};

export default SystemManagement;
