/**
 * 规则新增/编辑弹窗：按 scope + 语言动态渲染表单——
 * builtin-java（基础 + 三件套 pattern + JavaDeep 高级配置 + 试跑）、
 * builtin-go（内置检测器 / 自定义污点规则双模式 + 试跑）、
 * codeql（QL 全文）。内嵌 Method Sink 生成助手候选确认弹窗。
 */
import React, { useEffect, useState } from 'react';
import {
  Button,
  Collapse,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { RuleFormValues } from '../../types/sastRule';
import type { CodeQlRule, PatternCandidate, SastRule, VulnerabilityType } from '../../types/sastRule';
import {
  createCodeQlRule,
  createSastRule,
  generateMethodSinkPattern,
  previewGoDeepRule,
  previewJavaDeepRule,
  updateCodeQlRule,
  updateSastRule,
} from '../../services/sastRuleService';
import {
  GO_RULE_KEYS,
  GO_RULE_TYPES,
  RULE_MESSAGE_API_FALLBACK,
  SEVERITY_LEVELS,
  extractSinkArgumentIndices,
} from './constants';
import type { RuleMessageApi } from './constants';
import RulePreviewModal from './RulePreviewModal';
import type { RulePreviewResponse } from '../../types/sastRule';

const { Option } = Select;
const { TextArea } = Input;
const { Text, Paragraph } = Typography;

export type RuleEditScope = 'builtin' | 'codeql';

interface RuleEditModalProps {
  open: boolean;
  /** builtin：SAST 规则（java/go）；codeql：CodeQL 规则 */
  scope: RuleEditScope;
  mode: 'create' | 'edit';
  /** builtin 模式的目标语言 */
  language: 'java' | 'go';
  rule: SastRule | CodeQlRule | null;
  vulnerabilityTypes: VulnerabilityType[];
  messageApi?: RuleMessageApi;
  onCancel: () => void;
  onSaved: () => void;
}

const RuleEditModal: React.FC<RuleEditModalProps> = ({
  open,
  scope,
  mode,
  language,
  rule,
  vulnerabilityTypes,
  messageApi,
  onCancel,
  onSaved,
}) => {
  const notify = messageApi ?? RULE_MESSAGE_API_FALLBACK;
  const [form] = Form.useForm<RuleFormValues>();
  const [confirmLoading, setConfirmLoading] = useState(false);
  /** Go 规则弹窗模式：builtin 内置检测器 / custom 自定义污点规则 */
  const [goRuleMode, setGoRuleMode] = useState<'builtin' | 'custom'>('builtin');
  const [patternInput, setPatternInput] = useState('');
  const [patternCandidates, setPatternCandidates] = useState<PatternCandidate[]>([]);
  const [candidateModalVisible, setCandidateModalVisible] = useState(false);
  const [patternLoading, setPatternLoading] = useState(false);
  const [javaPreview, setJavaPreview] = useState<RulePreviewResponse | null>(null);
  const [javaPreviewOpen, setJavaPreviewOpen] = useState(false);
  const [javaPreviewLoading, setJavaPreviewLoading] = useState(false);
  const [goPreview, setGoPreview] = useState<RulePreviewResponse | null>(null);
  const [goPreviewOpen, setGoPreviewOpen] = useState(false);
  const [goPreviewLoading, setGoPreviewLoading] = useState(false);

  // 打开弹窗时按 scope/mode/language/rule 初始化表单
  useEffect(() => {
    if (!open) {
      return;
    }
    form.resetFields();
    setPatternInput('');
    setPatternCandidates([]);
    setCandidateModalVisible(false);
    setJavaPreview(null);
    setGoPreview(null);

    if (scope === 'codeql') {
      setGoRuleMode('builtin');
      if (mode === 'edit' && rule) {
        form.setFieldsValue(rule as CodeQlRule);
      }
      return;
    }

    if (mode === 'create') {
      if (language === 'go') {
        const firstGoRule = GO_RULE_KEYS[0];
        form.setFieldsValue({
          language: 'go',
          enabled: true,
          pattern: firstGoRule.value,
          ruleName: firstGoRule.ruleName,
          ruleType: firstGoRule.ruleType,
          severity: firstGoRule.severity,
          ruleDescription: firstGoRule.description,
        });
        setGoRuleMode('builtin');
      } else {
        form.setFieldsValue({ language: 'java', enabled: true });
        setGoRuleMode('builtin');
      }
      return;
    }

    // 编辑 SAST 规则
    const sastRule = (rule ?? {}) as SastRule;
    const editingGoRule = String(sastRule.language || '').toLowerCase() === 'go';
    if (editingGoRule) {
      const isCustomGo = !GO_RULE_KEYS.some((item) => item.value === sastRule.pattern);
      setGoRuleMode(isCustomGo ? 'custom' : 'builtin');
      if (isCustomGo) {
        // 自定义污点规则：保留规则代码与正则字段原样回显
        form.setFieldsValue({
          ...sastRule,
          sinkArgumentIndicesInput: extractSinkArgumentIndices(sastRule.javaDeepOptionsJson),
        });
      } else {
        const selected =
          GO_RULE_KEYS.find((item) => item.value === sastRule.pattern) ||
          GO_RULE_KEYS.find((item) => item.ruleType === sastRule.ruleType);
        form.setFieldsValue(
          selected
            ? {
                ...sastRule,
                pattern: selected.value,
                ruleType: selected.ruleType,
                severity: sastRule.severity || selected.severity,
                ruleDescription: sastRule.ruleDescription || selected.description,
              }
            : sastRule
        );
      }
    } else {
      form.setFieldsValue({
        ...sastRule,
        methodSinkPattern: sastRule.methodSinkPattern || sastRule.pattern,
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const handleGoRuleKeyChange = (value: string) => {
    const selected = GO_RULE_KEYS.find((item) => item.value === value);
    if (!selected) {
      return;
    }
    const currentName = form.getFieldValue('ruleName');
    const currentDescription = form.getFieldValue('ruleDescription');
    form.setFieldsValue({
      pattern: selected.value,
      ruleType: selected.ruleType,
      severity: selected.severity,
      ruleName: currentName || selected.ruleName,
      ruleDescription: currentDescription || selected.description,
    });
  };

  const handleGoRuleTypeChange = (value: string) => {
    if (goRuleMode !== 'builtin') {
      return;
    }
    const selected = GO_RULE_KEYS.find((item) => item.ruleType === value);
    if (selected) {
      handleGoRuleKeyChange(selected.value);
    }
  };

  const handleGoRuleModeChange = (modeValue: 'builtin' | 'custom') => {
    setGoRuleMode(modeValue);
    if (modeValue === 'custom') {
      form.setFieldsValue({
        pattern: undefined,
        methodSinkPattern: undefined,
        sourcePattern: undefined,
        sanitizerPattern: undefined,
        sinkArgumentIndicesInput: undefined,
      });
    } else {
      handleGoRuleKeyChange(GO_RULE_KEYS[0].value);
    }
  };

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      const payload = { ...values } as Record<string, unknown>;
      if (typeof payload.pattern === 'string') {
        payload.pattern = payload.pattern.trim();
      }
      (['methodSinkPattern', 'sourcePattern', 'sanitizerPattern', 'sourceCodePattern'] as const).forEach(
        (field) => {
          if (typeof payload[field] === 'string') {
            payload[field] = (payload[field] as string).trim();
          }
        }
      );
      if (payload.language !== 'go' && payload.methodSinkPattern && !payload.pattern) {
        payload.pattern = payload.methodSinkPattern;
      }
      if (payload.language === 'go') {
        // Go 自定义规则：参数位输入序列化为高级选项 JSON；内置模式由后端清空 javaDeep 字段
        const indicesInput = String(payload.sinkArgumentIndicesInput || '').trim();
        if (goRuleMode === 'custom' && indicesInput) {
          const indices = indicesInput
            .split(',')
            .map((v) => Number(v.trim()))
            .filter((v) => Number.isInteger(v) && v >= 0);
          payload.javaDeepOptionsJson =
            indices.length > 0 ? JSON.stringify({ sinkArgumentIndices: indices }) : undefined;
        } else {
          payload.javaDeepOptionsJson = undefined;
        }
      }
      delete payload.functionInput;
      delete payload.sinkArgumentIndicesInput;
      delete payload.goDeepPreviewSamplePath;
      delete payload.goDeepPreviewSampleCode;
      delete payload.javaDeepPreviewSamplePath;
      delete payload.javaDeepPreviewSampleCode;
      setConfirmLoading(true);

      if (scope === 'codeql') {
        if (mode === 'edit' && rule) {
          await updateCodeQlRule(rule.id, payload as Partial<CodeQlRule>);
        } else {
          await createCodeQlRule(payload as Partial<CodeQlRule>);
        }
        notify.success(mode === 'edit' ? 'CodeQL规则更新成功' : 'CodeQL规则创建成功');
      } else {
        if (mode === 'edit' && rule) {
          await updateSastRule((rule as SastRule).id, payload as Partial<SastRule>);
        } else {
          await createSastRule(payload as Partial<SastRule>);
        }
        notify.success(mode === 'edit' ? '规则更新成功' : '规则创建成功');
      }
      onSaved();
    } catch (error) {
      notify.error((error as Error).message || '保存失败，请检查表单数据');
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleJavaDeepPreview = async () => {
    try {
      const values = await form.validateFields();
      if (!values.javaDeepPreviewSampleCode || !String(values.javaDeepPreviewSampleCode).trim()) {
        notify.warning('请先填写 JavaDeep 试跑样例代码');
        return;
      }
      setJavaPreviewLoading(true);
      const payload = {
        ...values,
        pattern:
          typeof values.methodSinkPattern === 'string'
            ? values.methodSinkPattern.trim()
            : values.pattern,
        samplePath: values.javaDeepPreviewSamplePath,
        sampleCode: values.javaDeepPreviewSampleCode,
      } as Record<string, unknown>;
      delete payload.functionInput;
      delete payload.javaDeepPreviewSamplePath;
      delete payload.javaDeepPreviewSampleCode;
      const data = await previewJavaDeepRule(payload);
      setJavaPreview(data);
      setJavaPreviewOpen(true);
      if (data?.success) {
        notify.success(data.message || 'JavaDeep 规则试跑完成');
      } else {
        notify.error(data?.message || 'JavaDeep 规则试跑失败');
      }
    } catch (error) {
      notify.error((error as Error).message || 'JavaDeep 规则试跑失败');
    } finally {
      setJavaPreviewLoading(false);
    }
  };

  /** Go 自定义规则试跑：单规则 + 样例代码 → GO_DEEP worker */
  const handleGoDeepPreview = async () => {
    try {
      if (language !== 'go' || goRuleMode !== 'custom') {
        notify.warning('请先切换到自定义污点规则模式');
        return;
      }
      const values = await form.validateFields();
      const sampleCode = String(values.goDeepPreviewSampleCode || '').trim();
      if (!sampleCode) {
        notify.warning('请先填写 Go 规则试跑样例代码');
        return;
      }
      setGoPreviewLoading(true);
      const indicesInput = String(values.sinkArgumentIndicesInput || '').trim();
      const indices = indicesInput
        ? indicesInput.split(',').map((v) => Number(v.trim())).filter((v) => Number.isInteger(v) && v >= 0)
        : [];
      const payload: Record<string, unknown> = {
        ruleName: values.ruleName || 'Go 规则试跑',
        ruleDescription: values.ruleDescription,
        severity: values.severity || 'HIGH',
        ruleType: values.ruleType || 'go_deep_preview',
        pattern: values.pattern,
        methodSinkPattern: values.methodSinkPattern,
        sourcePattern: values.sourcePattern,
        sanitizerPattern: values.sanitizerPattern,
        samplePath: values.goDeepPreviewSamplePath,
        sampleCode,
      };
      if (indices.length > 0) {
        payload.javaDeepOptionsJson = JSON.stringify({ sinkArgumentIndices: indices });
      }
      const data = await previewGoDeepRule(payload);
      setGoPreview(data);
      setGoPreviewOpen(true);
      if (data?.success) {
        notify.success(data.message || 'Go 规则试跑完成');
      } else {
        notify.error(data?.message || 'Go 规则试跑失败');
      }
    } catch (error) {
      notify.error((error as Error).message || 'Go 规则试跑失败');
    } finally {
      setGoPreviewLoading(false);
    }
  };

  const handleGeneratePattern = async (generateMode: 'code' | 'ai') => {
    const functionInput = form.getFieldValue('functionInput') || patternInput;
    if (!functionInput || !String(functionInput).trim()) {
      notify.warning('请先输入函数/调用代码');
      return;
    }
    try {
      setPatternLoading(true);
      const data = await generateMethodSinkPattern(generateMode, functionInput);
      if (data.success) {
        setPatternCandidates(Array.isArray(data.candidates) ? data.candidates : []);
        setCandidateModalVisible(true);
      } else {
        notify.error(data.message || '生成失败');
      }
    } catch {
      notify.error('pattern 生成失败');
    } finally {
      setPatternLoading(false);
    }
  };

  const handleConfirmCandidate = (candidate: PatternCandidate) => {
    form.setFieldsValue({ methodSinkPattern: candidate.pattern });
    notify.success('已应用候选 pattern');
    setCandidateModalVisible(false);
  };

  const modalTitle =
    scope === 'codeql'
      ? mode === 'edit'
        ? '编辑 CodeQL 规则'
        : '添加 CodeQL 规则'
      : mode === 'edit'
        ? '编辑规则'
        : language === 'go'
          ? '添加 Go 规则'
          : '添加规则';

  return (
    <>
      <Modal
        title={modalTitle}
        open={open}
        onOk={handleSave}
        onCancel={onCancel}
        confirmLoading={confirmLoading}
        okText="保存"
        cancelText="取消"
        width={scope === 'codeql' ? 720 : 820}
      >
        <Form form={form} layout="vertical">
          {scope === 'builtin' && (
            <Form.Item name="language" hidden>
              <Input />
            </Form.Item>
          )}

          <Form.Item
            name="ruleName"
            label="规则名称"
            rules={[{ required: true, message: '请输入规则名称' }]}
          >
            <Input placeholder="请输入规则名称" />
          </Form.Item>

          <Form.Item
            name="ruleType"
            label="规则类型"
            extra={
              scope === 'builtin' && language === 'go'
                ? goRuleMode === 'builtin'
                  ? '由 Go 规则键自动带出。'
                  : '用于规则分组展示，可选内置类型或漏洞类型。'
                : undefined
            }
            rules={[{ required: true, message: '请选择规则类型' }]}
          >
            <Select
              placeholder="请选择规则类型"
              disabled={scope === 'builtin' && language === 'go' && goRuleMode === 'builtin'}
              onChange={
                scope === 'builtin' && language === 'go' && goRuleMode === 'builtin'
                  ? handleGoRuleTypeChange
                  : undefined
              }
            >
              {scope === 'builtin' && language === 'go'
                ? (goRuleMode === 'custom'
                    ? [
                        ...GO_RULE_TYPES,
                        ...vulnerabilityTypes
                          .filter((type) => type.enabled !== false)
                          .filter((type) => !GO_RULE_TYPES.some((t) => t.value === type.typeName))
                          .map((type) => ({
                            value: type.typeName,
                            label: type.typeDescription?.trim() || type.typeName,
                          })),
                      ].map((type) => (
                        <Option key={type.value} value={type.value}>
                          {type.label}
                        </Option>
                      ))
                    : GO_RULE_TYPES.map((type) => (
                        <Option key={type.value} value={type.value}>
                          {type.label}
                        </Option>
                      ))
                  )
                : vulnerabilityTypes
                    .filter(
                      (type) =>
                        type.enabled !== false ||
                        (rule != null && rule.ruleType === type.typeName)
                    )
                    .map((type) => (
                    <Option key={type.id} value={type.typeName}>
                      {type.typeDescription?.trim() || type.typeName}
                    </Option>
                  ))}
            </Select>
          </Form.Item>

          <Form.Item
            name="severity"
            label="严重程度"
            rules={[{ required: true, message: '请选择严重程度' }]}
          >
            <Select placeholder="请选择严重程度">
              {SEVERITY_LEVELS.map((level) => (
                <Option key={level.value} value={level.value}>
                  {level.label}
                </Option>
              ))}
            </Select>
          </Form.Item>

          {scope === 'codeql' && (
            <Form.Item
              name="codeqlQuery"
              label="CodeQL 查询语句"
              rules={[
                {
                  required: mode !== 'edit',
                  message: '请输入 CodeQL 查询语句',
                },
              ]}
              extra="完整 QL 或 QLS 文本；保存后将出现在规则列表中。"
            >
              <TextArea rows={10} placeholder="请输入完整 CodeQL 查询语句（QL/QLS 文本）" />
            </Form.Item>
          )}

          {scope === 'builtin' && language === 'go' && (
            <>
              <Form.Item label="规则模式">
                <Select
                  value={goRuleMode}
                  onChange={(value) => handleGoRuleModeChange(value as 'builtin' | 'custom')}
                  options={[
                    { value: 'builtin', label: '内置检测器（规则键 + 引擎默认正则）' },
                    { value: 'custom', label: '自定义污点规则（自由编写 Sink 正则）' },
                  ]}
                />
              </Form.Item>

              {goRuleMode === 'builtin' && (
                <Form.Item
                  name="pattern"
                  label="Go规则键"
                  extra="该值对应后端 Go 检测器规则键，用于控制扫描结果启停。"
                  rules={[
                    {
                      required: true,
                      message: '请选择 Go 规则键',
                    },
                  ]}
                >
                  <Select
                    placeholder="请选择 Go 检测器规则键"
                    showSearch
                    optionFilterProp="label"
                    onChange={handleGoRuleKeyChange}
                    options={GO_RULE_KEYS.map((item) => ({
                      value: item.value,
                      label: `${item.label}（${item.typeLabel}）`,
                    }))}
                  />
                </Form.Item>
              )}

              {goRuleMode === 'custom' && (
                <>
                  <Form.Item
                    name="pattern"
                    label="规则代码"
                    extra="小写字母开头，仅字母/数字/连字符（3-64位），用于扫描结果归组与展示，例如 go-custom-gorm-raw。"
                    rules={[
                      { required: true, message: '请输入规则代码' },
                      {
                        pattern: /^[a-z][a-z0-9-]{2,63}$/,
                        message: '规则代码须为小写字母开头的字母/数字/连字符（3-64位）',
                      },
                      {
                        validator: async (_, value) => {
                          if (value && GO_RULE_KEYS.some((item) => item.value === value)) {
                            throw new Error('规则代码不能与内置检测器规则键重名');
                          }
                        },
                      },
                    ]}
                  >
                    <Input placeholder="go-custom-gorm-raw" />
                  </Form.Item>
                  <Form.Item
                    name="methodSinkPattern"
                    label="Method Sink 正则"
                    rules={[
                      { required: true, message: '请输入 Method Sink 正则' },
                      {
                        validator: async (_, value) => {
                          if (!value || !String(value).trim()) return;
                          const patterns = String(value).split(/[\r\n,]+/).map((v) => v.trim()).filter(Boolean);
                          for (const p of patterns) {
                            try {
                              new RegExp(p);
                            } catch {
                              throw new Error(`正则无法编译: ${p}（以服务端 RE2 校验为准）`);
                            }
                          }
                        },
                      },
                    ]}
                    extra="匹配调用点文本，例如 \.Raw\s*\( 或 \bexec\.Command\s*\(；多个正则换行分隔。"
                  >
                    <TextArea rows={3} placeholder={'\\.Raw\\s*\\(\n\\.Exec\\s*\\('} />
                  </Form.Item>
                  <Form.Item
                    name="sourcePattern"
                    label="Source 正则"
                    extra="污点入口正则；留空使用平台默认 Web 输入源。多个正则换行分隔。"
                  >
                    <TextArea rows={2} placeholder={'\\.FormValue\\s*\\(\nr\\.Body'} />
                  </Form.Item>
                  <Form.Item
                    name="sanitizerPattern"
                    label="Sanitizer 正则"
                    extra="命中后该规则的发现将被抑制（仅抑制本规则）；留空表示不识别净化器。"
                  >
                    <TextArea rows={2} placeholder="sanitize\.Clean\s*\(" />
                  </Form.Item>
                  <Form.Item
                    name="sinkArgumentIndicesInput"
                    label="Sink 参数位"
                    extra="逗号分隔的参数下标（从 0 开始），如 1 表示仅检查第 2 个参数；留空表示任一污染参数命中即报。"
                    rules={[
                      {
                        validator: async (_, value) => {
                          if (!value || !String(value).trim()) return;
                          const parts = String(value).split(',').map((v) => v.trim()).filter(Boolean);
                          if (parts.length === 0 || parts.some((v) => !/^\d+$/.test(v))) {
                            throw new Error('请输入逗号分隔的非负整数，例如 1 或 0,1');
                          }
                        },
                      },
                    ]}
                  >
                    <Input placeholder="1" />
                  </Form.Item>
                  <Form.Item name="goDeepPreviewSamplePath" label="试跑文件名" initialValue="Preview.go">
                    <Input placeholder="Preview.go" />
                  </Form.Item>
                  <Form.Item
                    name="goDeepPreviewSampleCode"
                    label="试跑样例代码"
                    extra="须为带 package 子句的完整 .go 文件内容。"
                  >
                    <TextArea
                      rows={8}
                      placeholder={'package main\n\nimport "net/http"\n\nfunc Handler(w http.ResponseWriter, r *http.Request) {\n  query := r.FormValue("q")\n  db.Raw(query)\n}'}
                    />
                  </Form.Item>
                  <Form.Item>
                    <Button loading={goPreviewLoading} onClick={handleGoDeepPreview}>
                      Go 规则试跑
                    </Button>
                  </Form.Item>
                </>
              )}
            </>
          )}

          {scope === 'builtin' && language !== 'go' && (
            <>
              <Form.Item
                name="methodSinkPattern"
                label="Method Sink 正则"
                rules={[
                  {
                    required: true,
                    message: '请输入 Method Sink 正则',
                  },
                ]}
              >
                <Input placeholder="匹配 Method.logicalId，例如 java\\.lang\\.Runtime\\.exec.*" />
              </Form.Item>
              <Form.Item
                name="sourcePattern"
                label="Source 正则"
                extra="仅表达污点入口语义，不会被当作 Sink 查询。"
              >
                <Input placeholder="例如 getParameter|getHeader|@RequestParam" />
              </Form.Item>
              <Form.Item
                name="sanitizerPattern"
                label="Sanitizer 正则"
                extra="仅表达净化/校验语义，不会与 Sink pattern 混用。"
              >
                <Input placeholder="例如 escapeHtml|PreparedStatement" />
              </Form.Item>
              <Form.Item
                name="sourceCodePattern"
                label="源码文本正则"
                extra="仅供源码文本检测器使用；不能替代 Method Sink。"
              >
                <Input placeholder="可选，例如 SELECT.*FROM 或 <script>" />
              </Form.Item>
              <Form.Item name="functionInput" label="函数输入（用于生成 Method Sink）">
                <TextArea
                  rows={3}
                  placeholder="例如：java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process; 或 Runtime.getRuntime().exec(cmd)"
                  onChange={(event) => setPatternInput(event.target.value)}
                />
              </Form.Item>
              <Form.Item>
                <Space>
                  <Button loading={patternLoading} onClick={() => handleGeneratePattern('code')}>
                    代码方式生成
                  </Button>
                  <Button loading={patternLoading} type="primary" onClick={() => handleGeneratePattern('ai')}>
                    AI方式生成
                  </Button>
                </Space>
              </Form.Item>
              <Collapse
                size="small"
                ghost
                items={[
                  {
                    key: 'javaDeep',
                    label: 'JavaDeep 高级配置',
                    children: (
                      <>
                        <Form.Item
                          name="javaDeepSourcePatterns"
                          label="Source patterns"
                          extra="可填写 JSON 数组、逗号分隔或换行分隔；为空时使用默认 Web 输入源。"
                        >
                          <TextArea rows={3} placeholder={'["\\\\.getParameter\\\\s*\\\\(", "@RequestParam\\\\b"]'} />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepSinkPatterns"
                          label="Sink patterns"
                          extra="为空时回退到上方规则模式；可填写多个 sink pattern。"
                        >
                          <TextArea rows={3} placeholder={'Runtime\\\\.getRuntime\\\\(\\\\)\\\\.exec\\nProcessBuilder'} />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepSanitizerPatterns"
                          label="Sanitizer patterns"
                          extra="可填写净化、白名单校验或参数化 API；为空时使用默认 sanitizer。"
                        >
                          <TextArea rows={3} placeholder={'escapeHtml\\nPreparedStatement\\nsetString\\\\s*\\\\('} />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepOptionsJson"
                          label="Options JSON"
                          extra='例如 {"maxHits": 20, "callChainLimit": 10}，会合并进 JavaDeep rulePack options。'
                          rules={[
                            {
                              validator: async (_, value) => {
                                if (!value || !String(value).trim()) return;
                                try {
                                  const parsed = JSON.parse(String(value));
                                  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
                                    throw new Error('not object');
                                  }
                                } catch {
                                  throw new Error('请输入合法 JSON 对象');
                                }
                              },
                            },
                          ]}
                        >
                          <TextArea rows={3} placeholder='{"maxHits": 20}' />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepPreviewSamplePath"
                          label="试跑文件名"
                          initialValue="Preview.java"
                        >
                          <Input placeholder="Preview.java" />
                        </Form.Item>
                        <Form.Item name="javaDeepPreviewSampleCode" label="试跑样例代码">
                          <TextArea
                            rows={8}
                            placeholder={'class Preview {\n  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n    String cmd = request.getParameter("cmd");\n    Runtime.getRuntime().exec(cmd);\n  }\n}'}
                          />
                        </Form.Item>
                        <Form.Item>
                          <Button loading={javaPreviewLoading} onClick={handleJavaDeepPreview}>
                            JavaDeep 试跑
                          </Button>
                        </Form.Item>
                      </>
                    ),
                  },
                ]}
              />
            </>
          )}

          <Form.Item name="ruleDescription" label="规则描述">
            <TextArea rows={4} placeholder="请输入规则描述，包括漏洞原理和修复建议" />
          </Form.Item>

          <Form.Item name="enabled" label="启用状态" valuePropName="checked">
            <Switch defaultChecked />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="确认生成结果"
        open={candidateModalVisible}
        onCancel={() => setCandidateModalVisible(false)}
        footer={null}
        width={760}
      >
        <Paragraph type="secondary">请选择一个候选结果作为最终 pattern：</Paragraph>
        <Table
          rowKey={(record, idx) => `${record.pattern}-${idx}`}
          size="small"
          pagination={false}
          dataSource={patternCandidates}
          columns={[
            {
              title: 'Pattern',
              dataIndex: 'pattern',
              key: 'pattern',
              render: (text: string) => <Text code>{text}</Text>,
            },
            {
              title: '来源',
              dataIndex: 'source',
              key: 'source',
              width: 90,
              render: (text: string) => <Tag color={text === 'ai' ? 'purple' : 'blue'}>{text}</Tag>,
            },
            {
              title: '置信度',
              dataIndex: 'confidence',
              key: 'confidence',
              width: 90,
              render: (v: number) => `${v}%`,
            },
            {
              title: '说明',
              dataIndex: 'reason',
              key: 'reason',
            },
            {
              title: '操作',
              key: 'action',
              width: 100,
              render: (_, record) => (
                <Button type="link" onClick={() => handleConfirmCandidate(record)}>
                  使用
                </Button>
              ),
            },
          ]}
        />
      </Modal>

      <RulePreviewModal
        open={javaPreviewOpen}
        variant="java"
        result={javaPreview}
        onClose={() => setJavaPreviewOpen(false)}
      />
      <RulePreviewModal
        open={goPreviewOpen}
        variant="go"
        result={goPreview}
        onClose={() => setGoPreviewOpen(false)}
      />
    </>
  );
};

export default RuleEditModal;
