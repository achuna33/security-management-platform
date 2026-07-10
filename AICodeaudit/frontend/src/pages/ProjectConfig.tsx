import React, { useState, useEffect, useRef } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Divider,
  Input,
  Segmented,
  Select,
  Slider,
  Spin,
  Typography,
  message,
} from 'antd';
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useParams, useNavigate, useLocation } from 'react-router-dom';
import { get, post, put } from '../utils/api';
import { sha256HexFromFile } from '../utils/fileContentHash';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

// 项目接口定义
interface Project {
  id: number;
  name: string;
  version: string;
  description: string;
  language: string;
  status: string;
  createTime: string;
  updateTime: string;
}

interface ProjectConfigResponse {
  projectName?: string;
  version?: string;
  language?: string;
  engine?: string;
  detectionMethod?: string;
  securityLevel?: number;
  sendEmail?: string;
  fileUuid?: string | null;
  gitUrl?: string;
  gitBranch?: string;
  credentialId?: number | null;
  defaultScanMode?: 'full' | 'incremental';
  firstScanCompleted?: boolean;
  scanDependencies?: boolean;
  scanComponentVulnerabilities?: boolean;
  unzipFileBlacklist?: string | null;
}

interface FileInfoResponse {
  originalFilename?: string;
  fileSize?: number;
}

interface CredentialOption {
  id: number;
  purpose: string;
  kind: string;
}

const ProjectConfig: React.FC = () => {
  const { projectId, systemId } = useParams<{ projectId: string; systemId: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const fileInputRef = useRef<HTMLInputElement>(null);

  // 从URL参数中获取系统名称和版本号（新增项目时）
  const searchParams = new URLSearchParams(location.search);
  const isNewProject = projectId === 'new';
  const initialSystemName = searchParams.get('systemName') || '';
  const initialVersion = searchParams.get('version') || 'v1.0';

  // 状态管理
  const [project, setProject] = useState<Project | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [formData, setFormData] = useState({
    systemName: '',
    version: 'v1.0',
    language: '',
    engine: '内置引擎',
    detectionMethod: '本地上传', // 本地上传或Git拉取
    securityLevel: 1, // 0: 默认, 1: 高风险, 2: 自定义
    sendEmail: '否',
    fileUuid: null,
    gitUrl: '',
    gitBranch: 'main',
    credentialId: null as number | null,
    defaultScanMode: 'incremental' as 'full' | 'incremental',
    scanDependencies: false,
    scanComponentVulnerabilities: false,
    unzipFileBlacklist: '',
  });
  const [credentials, setCredentials] = useState<CredentialOption[]>([]);
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState<boolean>(false);
  const [branchError, setBranchError] = useState<string | null>(null);
  const branchSourceRef = useRef<{ url: string; credentialId: number | null } | null>(null);

  // 上传文件状态
  const [uploadedFile, setUploadedFile] = useState<{
    name: string;
    path: string;
    size: number;
  } | null>(null);

  const [languageError, setLanguageError] = useState<boolean>(false);

  const buildFallbackProject = (id: number, name: string, version: string, language = ''): Project => ({
    id,
    name,
    version,
    language,
    description: '',
    status: 'active',
    createTime: '',
    updateTime: '',
  });

  // 编程语言选项
  const languages = [
    { value: 'java源码', label: 'JAVA源码' },
    { value: 'java字节码', label: 'JAVA字节码' },
    { value: 'go', label: 'Go（开发中。）' },
  ];

  // 引擎选项
  const engines = [
    'SpotBug',
    '内置引擎',
    'CodeQL',
  ];

  // 规则集选项
  const ruleSets = [
    '默认规则集',
    '严格规则集',
    '宽松规则集',
    '自定义规则集',
  ];

  const labelStyle: React.CSSProperties = {
    fontWeight: 500,
    fontSize: '0.875rem',
    color: tokens.color.text.secondary,
  };

  const requiredMarkStyle: React.CSSProperties = {
    color: tokens.color.status.error,
    marginLeft: 2,
  };

  const sectionCardStyle: React.CSSProperties = {
    padding: 20,
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
  };

  const mutedPanelStyle: React.CSSProperties = {
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.muted,
    borderRadius: tokens.radius.sm,
  };

  const dashedPanelStyle: React.CSSProperties = {
    border: `1px dashed ${tokens.color.interactive.selectedBorder}`,
    background: tokens.color.interactive.hoverBg,
    borderRadius: tokens.radius.sm,
  };

  const infoBannerStyle: React.CSSProperties = {
    background: tokens.color.risk.low.bg,
    border: `1px solid ${tokens.color.risk.low.border}`,
    borderRadius: tokens.radius.sm,
  };

  const formRowStyle: React.CSSProperties = {
    display: 'grid',
    gridTemplateColumns: '132px 1fr',
    alignItems: 'center',
    gap: 12,
  };

  const sectionTitleStyle: React.CSSProperties = {
    fontSize: '0.9375rem',
    fontWeight: 600,
    color: tokens.color.text.primary,
    marginBottom: 12,
    display: 'flex',
    alignItems: 'center',
    gap: 8,
  };

  const SectionTitle: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <div style={sectionTitleStyle}>
      <span
        style={{
          width: 3,
          height: 14,
          borderRadius: 2,
          background: tokens.color.primary,
          flexShrink: 0,
        }}
      />
      <span>{children}</span>
    </div>
  );

  const RequiredLabel: React.FC<{ children: React.ReactNode; required?: boolean }> = ({
    children,
    required = false,
  }) => (
    <span style={labelStyle}>
      {children}
      {required && <span style={requiredMarkStyle}>*</span>}
    </span>
  );

  // 获取项目信息
  const fetchProject = async () => {
    if (!projectId) return;
    const numericProjectId = Number(projectId);

    setLoading(true);
    try {
      // 检查是否是新增项目
      if (isNewProject) {
        // 新增项目时，使用URL参数初始化表单
        setProject(buildFallbackProject(0, initialSystemName, initialVersion));

        setFormData({
          systemName: initialSystemName,
          version: initialVersion,
          language: '',
          engine: '内置引擎',
          detectionMethod: '本地上传',
          securityLevel: 1,
          sendEmail: '否',
          fileUuid: null,
          gitUrl: '',
          gitBranch: 'main',
          credentialId: null,
          defaultScanMode: 'incremental',
          scanDependencies: false,
          scanComponentVulnerabilities: false,
          unzipFileBlacklist: '',
        });
      } else {
        // 编辑项目时，从后端API获取项目基本信息
        const projectData = await get<Project | null>(`/api/projects/${projectId}`);

        if (projectData) {
          setProject(projectData);

          // 从后端API获取项目配置信息
          const configData = await get<ProjectConfigResponse | null>(`/api/project-configs/project/${projectId}`);
          if (configData) {
            // 使用配置数据初始化表单
            setFormData({
              systemName: configData.projectName || projectData.name,
              version: configData.version || 'v1.0',
              language: configData.language || '',
              engine: configData.engine || '内置引擎',
              detectionMethod: configData.detectionMethod || '本地上传',
              securityLevel: configData.securityLevel || 1,
              sendEmail: configData.sendEmail || '否',
              fileUuid: configData.fileUuid || null,
              gitUrl: configData.gitUrl || '',
              gitBranch: configData.gitBranch || 'main',
              credentialId: configData.credentialId || null,
              defaultScanMode: configData.defaultScanMode === 'full' ? 'full' : 'incremental',
              scanDependencies: Boolean(configData.scanDependencies),
              scanComponentVulnerabilities: Boolean(configData.scanComponentVulnerabilities),
              unzipFileBlacklist: configData.unzipFileBlacklist || '',
            });

            // 如果有fileUuid，设置已上传文件信息
            if (configData.fileUuid) {
              // 去除fileUuid中的文件后缀
              const fileUuidWithoutExtension = configData.fileUuid.includes('.')
                ? configData.fileUuid.substring(0, configData.fileUuid.lastIndexOf('.'))
                : configData.fileUuid;

              console.log('原始fileUuid:', configData.fileUuid);
              console.log('去除后缀后的fileUuid:', fileUuidWithoutExtension);

              // 从后端获取文件详细信息，包括原文件名
              try {
                const fileInfo = await get<FileInfoResponse>(`/api/files/info?fileUuid=${fileUuidWithoutExtension}`);
                console.log('获取到的文件信息:', fileInfo);
                setUploadedFile({
                  name: fileInfo.originalFilename || `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: fileInfo.fileSize || 0
                });
              } catch (error) {
                console.error('获取文件信息失败:', error);
                // 出错时使用默认值
                setUploadedFile({
                  name: `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: 0
                });
              }
            }
          } else {
            // 如果没有配置信息，使用默认值
            setFormData({
              systemName: projectData.name,
              version: projectData.version || 'v1.0',
              language: '',
              engine: '内置引擎',
              detectionMethod: '本地上传',
              securityLevel: 1,
              sendEmail: '否',
              fileUuid: null,
              gitUrl: '',
              gitBranch: 'main',
              credentialId: null,
              defaultScanMode: 'incremental',
              scanDependencies: false,
              scanComponentVulnerabilities: false,
              unzipFileBlacklist: '',
            });
          }
        } else {
          // 如果项目信息为空，使用默认值
          setProject(buildFallbackProject(Number.isFinite(numericProjectId) ? numericProjectId : 0, `项目${projectId}`, 'v1.0'));

          // 使用默认值初始化表单
          setFormData({
            systemName: `项目${projectId}`,
            version: 'v1.0',
            language: '',
            engine: '内置引擎',
            detectionMethod: '本地上传',
            securityLevel: 1,
            sendEmail: '否',
            fileUuid: null,
            gitUrl: '',
            gitBranch: 'main',
            credentialId: null,
            defaultScanMode: 'incremental',
            scanDependencies: false,
            scanComponentVulnerabilities: false,
            unzipFileBlacklist: '',
          });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取项目信息失败');

      // 出错时使用默认值
      setProject(
        buildFallbackProject(
          Number.isFinite(numericProjectId) ? numericProjectId : 0,
          isNewProject ? initialSystemName : `项目${projectId}`,
          isNewProject ? initialVersion : 'v1.0'
        )
      );

      setFormData({
        systemName: isNewProject ? initialSystemName : `项目${projectId}`,
        version: isNewProject ? initialVersion : 'v1.0',
        language: '',
        engine: '内置引擎',
        detectionMethod: '本地上传',
        securityLevel: 1,
        sendEmail: '否',
        fileUuid: null,
        gitUrl: '',
        gitBranch: 'main',
        credentialId: null,
        defaultScanMode: 'incremental',
        scanDependencies: false,
        scanComponentVulnerabilities: false,
        unzipFileBlacklist: '',
      });
    } finally {
      setLoading(false);
    }
  };

  // 初始化时获取项目信息
  useEffect(() => {
    fetchProject();
  }, [projectId]);

  useEffect(() => {
    const fetchCredentials = async () => {
      try {
        const data = await get('/api/credentials') as CredentialOption[];
        setCredentials(Array.isArray(data) ? data : []);
      } catch (err) {
        console.error('获取凭证列表失败:', err);
      }
    };
    fetchCredentials();
  }, []);

  useEffect(() => {
    setBranchOptions([]);
    setBranchError(null);
    branchSourceRef.current = null;
  }, [formData.gitUrl, formData.credentialId, formData.detectionMethod]);

  // 处理表单输入变化
  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value } = e.target;
    const parsedValue = name === 'credentialId'
      ? (value === '' ? null : Number(value))
      : value;
    setFormData(prev => ({
      ...prev,
      [name]: parsedValue,
    }));
  };

  const handleSegmentedChange = (
    field: 'language' | 'detectionMethod' | 'engine'
  ) => (newValue: string) => {
    if (newValue === null || newValue === undefined) return;
    if (field === 'language') {
      setLanguageError(false);
    }
    setFormData(prev => ({
      ...prev,
      [field]: newValue,
    }));
  };

  const fetchGitBranches = async () => {
    if (branchLoading || formData.detectionMethod !== 'Git拉取') {
      return;
    }
    const trimmedUrl = formData.gitUrl.trim();
    if (!trimmedUrl) {
      return;
    }
    const credentialId = formData.credentialId ?? null;
    const cached = branchSourceRef.current;
    if (
      cached &&
      cached.url === trimmedUrl &&
      cached.credentialId === credentialId &&
      branchOptions.length > 0
    ) {
      return;
    }

    setBranchLoading(true);
    setBranchError(null);
    try {
      const params = new URLSearchParams({ gitUrl: trimmedUrl });
      if (credentialId) {
        params.append('credentialId', String(credentialId));
      }
      const data = await get<string[]>(`/api/git/branches?${params.toString()}`);
      setBranchOptions(Array.isArray(data) ? data : []);
      branchSourceRef.current = { url: trimmedUrl, credentialId };
    } catch (err) {
      console.error('获取Git分支失败:', err);
      setBranchError(err instanceof Error ? err.message : '获取Git分支失败');
      setBranchOptions([]);
    } finally {
      setBranchLoading(false);
    }
  };

  // 处理安全级别变化
  const handleSecurityLevelChange = (newValue: number) => {
    setFormData(prev => ({
      ...prev,
      securityLevel: newValue,
    }));
  };

  // 返回项目列表页面
  const handleBack = () => {
    navigate(`/system/${systemId}/projects`);
  };

  // 保存配置
  const handleSaveConfig = async () => {
    try {
      if (!String(formData.language || '').trim()) {
        setLanguageError(true);
        alert('请选择编程语言类型');
        return;
      }
      if (formData.detectionMethod === 'Git拉取' && !formData.gitUrl.trim()) {
        alert('Git拉取方式下，Git仓库地址不能为空');
        return;
      }
      let currentProjectId: number;

      // 检查是否是新增项目
      if (isNewProject) {
        // 构建项目数据
        const projectData = {
          name: formData.systemName,
          systemId: parseInt(systemId),
          version: formData.version,
          language: formData.language,
          detectionMethod: formData.detectionMethod,
          configCompleted: false,
          auditCompleted: false,
          hasUnfixedVulnerabilities: false,
          status: 'active',
        };

        // 调用后端API创建项目
        const newProject = await post<any>('/api/projects', projectData);
        if (!newProject?.id) throw new Error('创建项目成功，但无法获取项目ID');
        currentProjectId = newProject.id as number;
      } else {
        // 编辑项目时，使用现有项目ID
        currentProjectId = parseInt(projectId);
      }

      // 构建配置数据
      const configData = {
        projectId: currentProjectId,
        projectName: formData.systemName,
        systemId: parseInt(systemId),
        version: formData.version,
        language: formData.language,
        engine: formData.engine,
        securityLevel: formData.securityLevel,
        sendEmail: formData.sendEmail,
        detectionMethod: formData.detectionMethod,
        gitConfigId: null,
        gitUrl: formData.detectionMethod === 'Git拉取' ? formData.gitUrl.trim() : '',
        gitBranch: formData.detectionMethod === 'Git拉取' ? (formData.gitBranch.trim() || 'main') : '',
        credentialId: formData.detectionMethod === 'Git拉取' ? formData.credentialId : null,
        fileUuid: formData.fileUuid,
        defaultScanMode: formData.defaultScanMode,
        scanDependencies: formData.scanDependencies,
        scanComponentVulnerabilities: formData.scanComponentVulnerabilities,
        unzipFileBlacklist: formData.unzipFileBlacklist,
      };

      // 打印配置数据，检查fileUuid字段
      console.log('提交的配置数据:', configData);

      // 调用后端API保存配置
      const result = await post('/api/project-configs', configData);
      console.log('保存配置成功:', result);

      // 保存成功后显示提示信息
      alert('配置保存成功');

      // 跳转到项目列表页面
      navigate(`/system/${systemId}/projects`);
    } catch (err) {
      alert('保存配置失败: ' + (err instanceof Error ? err.message : '未知错误'));
    }
  };

  // 上传文件
  const handleFileUpload = () => {
    // 实际项目中应该实现文件上传功能
    console.log('上传文件');
  };

  const filteredBranchOptions = branchOptions
    .filter(option =>
      option.toLowerCase().includes((formData.gitBranch || '').toLowerCase())
    )
    .map(option => ({ value: option }));

  const hasGitUrl = Boolean(formData.gitUrl.trim());
  const branchHelperText = branchError
    ? branchError
    : (hasGitUrl
      ? (branchOptions.length > 0
        ? '输入关键字可模糊匹配分支，支持手动输入'
        : '点击下拉自动获取远程分支列表')
      : '请先输入Git仓库地址');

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
      <div style={{ marginBottom: 24 }}>
        <Button
          type="text"
          icon={<ArrowLeftOutlined />}
          onClick={handleBack}
          style={{
            color: tokens.color.text.tertiary,
            paddingLeft: 0,
            marginBottom: 10,
            fontSize: '0.875rem',
          }}
        >
          返回项目列表
        </Button>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={ps.pageHeaderIcon}>
            <SettingOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
          </div>
          <div>
            <Title
              level={4}
              style={{
                fontWeight: 600,
                color: tokens.color.text.primary,
                lineHeight: 1.4,
                fontSize: '1.125rem',
                margin: 0,
              }}
            >
              {project ? `${project.name} - 配置信息` : '项目配置'}
            </Title>
            <Text style={{ color: tokens.color.text.secondary, fontSize: '0.75rem' }}>
              配置扫描参数与代码接入方式
            </Text>
          </div>
        </div>
      </div>

      {/* 错误提示 */}
      {error && (
        <Alert
          type="error"
          message={error}
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 20, borderRadius: 8 }}
        />
      )}

      {/* 配置表单 */}
      <Card
        style={{
          ...ps.card,
          maxWidth: 1100,
          padding: 0,
        }}
        styles={{ body: { padding: 24 } }}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>

          <div style={sectionCardStyle}>
            <SectionTitle>基础信息</SectionTitle>
            <Divider style={{ margin: '0 0 11px' }} />
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 11 }}>
              {/* 工程名称 */}
              <div style={formRowStyle}>
                <RequiredLabel required>系统名称</RequiredLabel>
                <Input
                  name="systemName"
                  value={formData.systemName}
                  onChange={handleInputChange}
                  required
                  style={{ borderRadius: tokens.radius.sm }}
                />
              </div>

              {/* 版本或说明 */}
              <div style={formRowStyle}>
                <RequiredLabel required>版本或说明</RequiredLabel>
                <Input
                  name="version"
                  value={formData.version}
                  onChange={handleInputChange}
                  required
                  style={{ borderRadius: tokens.radius.sm }}
                />
              </div>

              {/* 编程语言类型 */}
              <div style={formRowStyle}>
                <RequiredLabel required>编程语言类型</RequiredLabel>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  <Select
                    value={formData.language || undefined}
                    onChange={(value) => {
                      setLanguageError(false);
                      setFormData(prev => ({ ...prev, language: value }));
                    }}
                    placeholder="请选择编程语言类型"
                    status={languageError ? 'error' : undefined}
                    style={{
                      width: '100%',
                      maxWidth: 320,
                      ...(formData.language
                        ? {
                            background: tokens.color.interactive.selectedBg,
                          }
                        : {}),
                    }}
                    options={languages.map((lang) => ({
                      value: lang.value,
                      label: lang.label,
                    }))}
                  />
                  {languageError && (
                    <Text style={{ color: tokens.color.status.error, fontSize: 12 }}>
                      编程语言类型为必选项，请先选择后再保存
                    </Text>
                  )}
                </div>
              </div>

              {/* 检测方式 */}
              <div style={formRowStyle}>
                <RequiredLabel required>检测方式</RequiredLabel>
                <Segmented
                  value={formData.detectionMethod}
                  onChange={handleSegmentedChange('detectionMethod')}
                  options={[
                    { label: '本地上传', value: '本地上传' },
                    { label: 'Git拉取', value: 'Git拉取' },
                  ]}
                />
              </div>

              {/* 引擎选择 */}
              <div style={formRowStyle}>
                <RequiredLabel required>引擎选择</RequiredLabel>
                <Segmented
                  value={formData.engine}
                  onChange={handleSegmentedChange('engine')}
                  options={engines.map((engine) => ({ label: engine, value: engine }))}
                />
              </div>
            </div>
          </div>

          <div style={sectionCardStyle}>
            <SectionTitle>扫描策略</SectionTitle>
            <Divider style={{ margin: '0 0 8px' }} />
            {/* 检测安全级别 */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
                marginLeft: 112,
                padding: 16,
                ...mutedPanelStyle,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                <Text style={{ fontWeight: 500, color: tokens.color.status.error }}>*</Text>
                <Text style={{ fontWeight: 500 }}>检测安全级别</Text>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <Slider
                  value={formData.securityLevel}
                  onChange={handleSecurityLevelChange}
                  step={1}
                  min={0}
                  max={2}
                  marks={{ 0: '', 1: '', 2: '' }}
                  trackStyle={{ background: tokens.color.primary }}
                  railStyle={{ background: tokens.color.border.default, opacity: 0.4 }}
                />
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '0 4px' }}>
                  <Text
                    style={{
                      color: formData.securityLevel === 0
                        ? tokens.color.primary
                        : tokens.color.text.secondary,
                    }}
                  >
                    默认
                  </Text>
                  <Text
                    style={{
                      color: formData.securityLevel === 1
                        ? tokens.color.status.error
                        : tokens.color.text.secondary,
                    }}
                  >
                    高风险
                  </Text>
                  <Text
                    style={{
                      color: formData.securityLevel === 2
                        ? tokens.color.primary
                        : tokens.color.text.secondary,
                    }}
                  >
                    自定义
                  </Text>
                </div>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>默认扫描模式</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Segmented
                  value={formData.defaultScanMode}
                  onChange={(value) => setFormData((prev) => ({
                    ...prev,
                    defaultScanMode: value as 'full' | 'incremental',
                  }))}
                  options={[
                    { label: '全量扫描', value: 'full' },
                    { label: '增量扫描', value: 'incremental' },
                  ]}
                />
                <Text type="secondary" style={{ fontSize: 12 }}>
                  项目级设置优先于系统全局默认；首次扫描将自动使用全量，完成后按此默认执行。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>扫描依赖</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Checkbox
                  checked={formData.scanDependencies}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    scanDependencies: event.target.checked,
                  }))}
                >
                  扫描依赖代码
                </Checkbox>
                <Checkbox
                  checked={formData.scanComponentVulnerabilities}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    scanComponentVulnerabilities: event.target.checked,
                  }))}
                >
                  扫描组件漏洞
                </Checkbox>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  依赖代码影响 SAST 调用图范围；组件漏洞控制 SCA 阶段是否执行。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>解压黑名单</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Input.TextArea
                  value={formData.unzipFileBlacklist}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    unzipFileBlacklist: event.target.value,
                  }))}
                  autoSize={{ minRows: 3, maxRows: 6 }}
                  placeholder="每行一个目录前缀，例如 BOOT-INF/lib/"
                  style={{ borderRadius: tokens.radius.sm }}
                />
                <Text type="secondary" style={{ fontSize: 12 }}>
                  项目级配置会与全局变量 Unzip_file_blackList 合并，仅影响当前项目。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            {/* 发送邮件 */}
            <div style={formRowStyle}>
              <RequiredLabel>发送邮件</RequiredLabel>
              <Select
                value={formData.sendEmail}
                onChange={(value) => setFormData(prev => ({ ...prev, sendEmail: value }))}
                style={{ width: '100%', borderRadius: tokens.radius.sm }}
                options={[
                  { value: '是', label: '是' },
                  { value: '否', label: '否' },
                ]}
              />
            </div>
          </div>

          <div style={sectionCardStyle}>
            <SectionTitle>代码接入方式</SectionTitle>
            <Divider style={{ margin: '0 0 12px' }} />

            {/* 文件上传 */}
            {formData.detectionMethod === '本地上传' && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  gap: 13,
                  padding: 20,
                  ...dashedPanelStyle,
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  hidden
                  accept=".zip,.rar,.jar,.war,.ear,.apk"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;

                    const hide = message.loading('正在校验并上传文件...', 0);

                    try {
                      const expectedSha256 = await sha256HexFromFile(file);
                      const formData = new FormData();
                      formData.append('file', file);
                      formData.append('expectedSha256', expectedSha256);
                      if (projectId && projectId !== 'new') {
                        formData.append('projectId', projectId);
                      }

                      const response = await fetch('/api/files/upload', {
                        method: 'POST',
                        headers: {
                          Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
                        },
                        body: formData,
                      });
                      const data = await response.json();
                      if (!response.ok) {
                        throw new Error(data.message || data.error || '上传失败');
                      }

                      const filePath = `/uploads/${data.filename}`;
                      setUploadedFile({
                        name: data.originalFilename,
                        path: filePath,
                        size: data.size,
                      });

                      hide();
                      message.success('文件上传成功');

                      setFormData((prev) => ({
                        ...prev,
                        fileUuid: data.filename,
                      }));
                    } catch (error) {
                      console.error('上传失败:', error);
                      hide();
                      message.error(
                        '上传失败: ' + (error instanceof Error ? error.message : '未知错误')
                      );
                    }
                  }}
                />
                <Button
                  type="primary"
                  onClick={() => fileInputRef.current?.click()}
                  style={{
                    borderRadius: 8,
                    padding: '4px 20px',
                    fontSize: '0.875rem',
                    fontWeight: 500,
                  }}
                >
                  上传代码包(zip/rar压缩包或jar/war/ear/apk包)
                </Button>

                <div style={{ width: '100%', maxWidth: 720, textAlign: 'left' }}>
                  {/* 已上传文件信息 */}
                  {uploadedFile && (
                    <div style={{ marginBottom: 10, padding: 12, ...infoBannerStyle }}>
                      <Text strong style={{ display: 'block', marginBottom: 8 }}>已上传文件</Text>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                        <Text style={{ flex: 1, wordBreak: 'break-all' }}>
                          <span style={{ color: tokens.color.text.secondary }}>文件路径: </span>
                          {uploadedFile.path}
                        </Text>
                        <Button
                          size="small"
                          icon={<DownloadOutlined />}
                          onClick={() => {
                            // 从文件路径中提取文件名
                            const filename = uploadedFile.path.split('/').pop();
                            if (filename) {
                              // 打开下载链接
                              window.open(`/api/files/download?filename=${filename}`, '_blank');
                            }
                          }}
                          style={{
                            borderColor: tokens.color.border.default,
                            color: tokens.color.text.secondary,
                          }}
                        >
                          下载
                        </Button>
                      </div>
                      <Text style={{ display: 'block', marginTop: 8, wordBreak: 'break-all' }}>
                        <span style={{ color: tokens.color.text.secondary }}>原文件名: </span>
                        {uploadedFile.name}
                      </Text>
                      <Text style={{ display: 'block', marginTop: 8, color: tokens.color.text.secondary, fontSize: 12 }}>
                        文件大小: {Math.round(uploadedFile.size / 1024)} KB
                      </Text>
                    </div>
                  )}

                  {/* 上传提示 */}
                  <Text style={{ display: 'block', marginBottom: 4, color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 检测前,请把与检测无关的文件(.svn,.git,exe,word)等删除,以免影响检测效率
                  </Text>
                  <Text style={{ display: 'block', marginBottom: 4, color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 上传jar/war/ear包时，如果不包含源文件(java)，项目检测类型请选择JAVA字节码
                  </Text>
                  <Text style={{ display: 'block', color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 压缩包支持zip/rar，使用主流压缩工具(WinRAR,7-zip)直接打包即可；其它压缩格式可能导致解压失败
                  </Text>
                </div>
              </div>
            )}

            {/* Git拉取配置 */}
            {formData.detectionMethod === 'Git拉取' && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12,
                  padding: 16,
                  marginLeft: 112,
                  ...mutedPanelStyle,
                }}
              >
                <Text strong style={{ color: tokens.color.text.primary }}>
                  Git 拉取配置
                </Text>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100 }}>Git仓库地址</span>
                  <Input
                    name="gitUrl"
                    value={formData.gitUrl}
                    onChange={handleInputChange}
                    placeholder="请输入Git仓库地址"
                    style={{ borderRadius: tokens.radius.sm }}
                  />
                </div>
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100, marginTop: 6 }}>分支</span>
                  <div style={{ flex: 1 }}>
                    <AutoComplete
                      value={formData.gitBranch || ''}
                      options={filteredBranchOptions}
                      disabled={!formData.gitUrl.trim()}
                      onFocus={() => {
                        fetchGitBranches();
                      }}
                      onDropdownVisibleChange={(open) => {
                        if (open) {
                          fetchGitBranches();
                        }
                      }}
                      onChange={(value) => {
                        setFormData(prev => ({ ...prev, gitBranch: value }));
                      }}
                      onSearch={(value) => {
                        setFormData(prev => ({ ...prev, gitBranch: value }));
                      }}
                      placeholder="请输入或选择分支名称"
                      status={branchError ? 'error' : undefined}
                      notFoundContent={
                        branchLoading ? (
                          <Spin size="small" />
                        ) : (
                          formData.gitUrl.trim() ? '未获取到分支' : '请先输入Git仓库地址'
                        )
                      }
                      style={{ width: '100%' }}
                    />
                    <Text
                      type={branchError ? 'danger' : 'secondary'}
                      style={{ display: 'block', marginTop: 4, fontSize: 12 }}
                    >
                      {branchHelperText}
                    </Text>
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100 }}>凭证</span>
                  <Select
                    value={formData.credentialId ?? ''}
                    onChange={(value) =>
                      setFormData(prev => ({
                        ...prev,
                        credentialId: value === '' || value === undefined ? null : Number(value),
                      }))
                    }
                    style={{ width: '100%', borderRadius: tokens.radius.sm }}
                    options={[
                      { value: '', label: '不使用凭证（公开仓库）' },
                      ...credentials.map((item) => ({
                        value: item.id,
                        label: `${item.purpose} (${item.kind})`,
                      })),
                    ]}
                  />
                </div>
              </div>
            )}
          </div>

          {/* 保存按钮 */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              alignItems: 'center',
              gap: 12,
              marginTop: 8,
              paddingTop: 16,
              borderTop: `1px solid ${tokens.color.border.divider}`,
            }}
          >
            <Button
              onClick={handleBack}
              style={{
                borderColor: tokens.color.border.default,
                color: tokens.color.text.secondary,
              }}
            >
              取消
            </Button>
            <Button
              type="primary"
              onClick={handleSaveConfig}
              style={{ padding: '0 20px' }}
            >
              保存配置
            </Button>
          </div>
        </div>
      </Card>

      {/* 加载中 */}
      <Spin fullscreen spinning={loading} />
    </div>
  );
};

export default ProjectConfig;
