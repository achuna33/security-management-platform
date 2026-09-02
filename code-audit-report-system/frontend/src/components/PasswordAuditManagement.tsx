// @ts-nocheck
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button, Card, Col, Descriptions, Form, Input, Row, Segmented, Select,
  Space, Table, Tag, Typography, Upload, message, Statistic,
} from 'antd';
import {
  CheckCircleOutlined, DatabaseOutlined, FileExcelOutlined, KeyOutlined,
  DownloadOutlined, ReloadOutlined, SearchOutlined, UploadOutlined, WarningOutlined,
} from '@ant-design/icons';
import { passwordAuditApi } from '../services/api';
import { useActionPermissions } from '../hooks/useActionPermissions';
import './PasswordAuditManagement.css';

const { Title, Text } = Typography;

const CHECK_MODE_OPTIONS = [
  { label: '明文', value: 'plaintext' },
  { label: '密文', value: 'ciphertext' },
];

const SALT_MODE_OPTIONS = [
  { label: '盐 + 密码', value: 'prepend' },
  { label: '密码 + 盐', value: 'append' },
];

const DIGEST_ALGOS = ['md5', 'sha1', 'sha256', 'sha512', 'sm3'];

const RSA_ALGO = 'rsa';

const RSA_PRIVATE_KEY_HINT = (
  <div className="password-audit__rsa-key-help">
    <div>检测时填写与密文匹配的未加密 RSA 私钥 PEM，必须保留完整头尾：</div>
    <div><code>-----BEGIN PRIVATE KEY-----</code> ... <code>-----END PRIVATE KEY-----</code>（PKCS#8）</div>
    <div><code>-----BEGIN RSA PRIVATE KEY-----</code> ... <code>-----END RSA PRIVATE KEY-----</code>（PKCS#1）</div>
    <div>密文填写 Base64 或 hex（不带 PEM 头尾）；不支持 OPENSSH 私钥、证书和带密码的加密私钥。生成装库密文时必须使用对应公钥。</div>
  </div>
);

const ALGORITHM_LABELS: Record<string, string> = {
  rsa: 'rsa (RSA 加密密码检测)',
};

const PasswordAuditManagement: React.FC = () => {
  const [algorithms, setAlgorithms] = useState<string[]>([]);
  const [singleForm] = Form.useForm();
  const [batchForm] = Form.useForm();
  const [singleLoading, setSingleLoading] = useState(false);
  const [batchLoading, setBatchLoading] = useState(false);
  const [templateLoading, setTemplateLoading] = useState(false);
  const [exportLoading, setExportLoading] = useState(false);
  const [singleResult, setSingleResult] = useState<any>(null);
  const [batchResults, setBatchResults] = useState<any[]>([]);
  const [batchFile, setBatchFile] = useState<any>(null);
  const { canExportPasswordAudits } = useActionPermissions();

  const singleMode = Form.useWatch('checkMode', singleForm);
  const singleAlgorithm = Form.useWatch('algorithm', singleForm);
  const batchMode = Form.useWatch('checkMode', batchForm);
  const batchAlgorithm = Form.useWatch('algorithm', batchForm);
  const isRsaAlgorithm = (algorithm?: string) => algorithm === RSA_ALGO;

  const fetchAlgorithms = useCallback(async () => {
    try {
      const data = await passwordAuditApi.algorithms();
      setAlgorithms(Array.isArray(data) ? data : []);
    } catch {
      setAlgorithms(['md5', 'sha1', 'sha256', 'sha512', 'sm3']);
    }
  }, []);

  useEffect(() => {
    fetchAlgorithms();
    singleForm.setFieldsValue({ checkMode: 'plaintext', algorithm: 'md5', saltMode: 'prepend' });
    batchForm.setFieldsValue({ checkMode: 'plaintext', algorithm: 'md5', saltMode: 'prepend' });
  }, [batchForm, fetchAlgorithms, singleForm]);

  useEffect(() => {
    if (isRsaAlgorithm(singleAlgorithm)) {
      singleForm.resetFields(['salt', 'saltMode', 'ivHex']);
    }
  }, [singleAlgorithm, singleForm]);

  useEffect(() => {
    if (isRsaAlgorithm(batchAlgorithm)) {
      batchForm.resetFields(['salt', 'saltMode', 'ivHex']);
    }
  }, [batchAlgorithm, batchForm]);

  const algorithmOptions = useMemo(
    () => (algorithms.length ? algorithms : ['md5']).map((algo) => ({
      value: algo,
      label: ALGORITHM_LABELS[algo] || algo,
    })),
    [algorithms],
  );

  const needsKey = (mode?: string, algorithm?: string) =>
    mode === 'ciphertext' && algorithm && !DIGEST_ALGOS.includes(algorithm);

  const needsIv = (mode?: string, algorithm?: string) =>
    mode === 'ciphertext' && String(algorithm || '').endsWith('-cbc');

  const buildBatchFormData = async () => {
    const values = await batchForm.validateFields();
    if (!batchFile) {
      message.warning('请上传 Excel 文件');
      return null;
    }
    const formData = new FormData();
    Object.entries(values).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        formData.append(key, String(value));
      }
    });
    formData.append('file', batchFile);
    return formData;
  };

  const handleSingleCheck = async () => {
    try {
      const values = await singleForm.validateFields();
      setSingleLoading(true);
      const result = await passwordAuditApi.check(values);
      setSingleResult(result);
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '检测失败');
    } finally {
      setSingleLoading(false);
    }
  };

  const handleBatchCheck = async () => {
    try {
      const formData = await buildBatchFormData();
      if (!formData) return;
      setBatchLoading(true);
      const result = await passwordAuditApi.batchCheck(formData);
      setBatchResults(Array.isArray(result) ? result : []);
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '批量检测失败');
    } finally {
      setBatchLoading(false);
    }
  };

  const handleDownloadTemplate = async () => {
    try {
      const values = batchForm.getFieldsValue();
      setTemplateLoading(true);
      await passwordAuditApi.downloadBatchTemplate({
        checkMode: values.checkMode || 'plaintext',
        algorithm: values.algorithm || 'md5',
      });
    } catch (error: any) {
      message.error(error?.message || '下载模板失败');
    } finally {
      setTemplateLoading(false);
    }
  };

  const handleBatchExport = async () => {
    try {
      const formData = await buildBatchFormData();
      if (!formData) return;
      setExportLoading(true);
      await passwordAuditApi.exportBatchCheck(formData);
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '导出失败');
    } finally {
      setExportLoading(false);
    }
  };

  const resetSingle = () => {
    singleForm.resetFields();
    singleForm.setFieldsValue({ checkMode: 'plaintext', algorithm: 'md5', saltMode: 'prepend' });
    setSingleResult(null);
  };

  const resetBatch = () => {
    batchForm.resetFields();
    batchForm.setFieldsValue({ checkMode: 'plaintext', algorithm: 'md5', saltMode: 'prepend' });
    setBatchFile(null);
    setBatchResults([]);
  };

  const renderCryptoFields = (mode: string, algorithm: string, requireSecrets = true) => {
    if (mode !== 'ciphertext') return null;
    const isRsa = isRsaAlgorithm(algorithm);
    return (
      <div className="password-audit__crypto-grid">
        <Row gutter={12}>
          <Col xs={24} md={8}>
            <Form.Item name="algorithm" label="算法" rules={[{ required: true }]}> 
              <Select options={algorithmOptions} />
            </Form.Item>
          </Col>
          {!isRsa && (
            <>
              <Col xs={24} md={8}>
                <Form.Item name="salt" label="盐值">
                  <Input placeholder="可为空" />
                </Form.Item>
              </Col>
              <Col xs={24} md={8}>
                <Form.Item name="saltMode" label="盐拼接方式">
                  <Select options={SALT_MODE_OPTIONS} />
                </Form.Item>
              </Col>
            </>
          )}
        </Row>
        {needsKey(mode, algorithm) && (
          <Form.Item
            name="keyHex"
            label={isRsa ? 'RSA 私钥 PEM（用于解密检测）' : 'Key hex'}
            rules={requireSecrets ? [{ required: true, message: isRsa ? '请填写 RSA 私钥 PEM' : '请填写 Key hex' }] : []}
            extra={isRsa ? RSA_PRIVATE_KEY_HINT : undefined}
          >
            {isRsa
              ? <Input.TextArea
                autoSize={{ minRows: 5, maxRows: 10 }}
                placeholder={'-----BEGIN PRIVATE KEY-----\nBase64 内容\n-----END PRIVATE KEY-----'}
              />
              : <Input placeholder="00112233445566778899aabbccddeeff" />}
          </Form.Item>
        )}
        {needsIv(mode, algorithm) && (
          <Form.Item
            name="ivHex"
            label="IV hex"
            rules={requireSecrets ? [{ required: true, message: '请填写 IV hex' }] : []}
          >
            <Input placeholder="0102030405060708090a0b0c0d0e0f10" />
          </Form.Item>
        )}
      </div>
    );
  };

  const resultColumns = [
    { title: '行号', dataIndex: 'rowNo', key: 'rowNo', width: 80 },
    { title: '账号', dataIndex: 'account', key: 'account', width: 160, render: (v: string) => v || '-' },
    { title: '检测值', dataIndex: 'inputValue', key: 'inputValue', ellipsis: true },
    {
      title: '形式',
      dataIndex: 'checkMode',
      key: 'checkMode',
      width: 100,
      render: (v: string) => (v === 'ciphertext' ? '密文' : '明文'),
    },
    {
      title: '结果',
      dataIndex: 'weak',
      key: 'weak',
      width: 110,
      render: (weak: boolean) => weak ? <Tag color="error" icon={<WarningOutlined />}>弱口令</Tag> : <Tag color="success" icon={<CheckCircleOutlined />}>未命中</Tag>,
    },
    { title: '命中明文', dataIndex: 'matchedPlaintext', key: 'matchedPlaintext', width: 160, render: (v: string) => v || '-' },
    { title: '说明', dataIndex: 'message', key: 'message', ellipsis: true },
  ];

  return (
    <div className="password-audit">
      <div className="password-audit__header">
        <div>
          <Title level={4} className="password-audit__title">弱口令检测</Title>
          <Space size={8} wrap>
            <Tag icon={<DatabaseOutlined />} color="blue">Go dist 中文字典</Tag>
            <Tag color="geekblue">53071 条</Tag>
            <Tag color="default">明文 / 密文</Tag>
          </Space>
        </div>
        <Space size={12} wrap>
          <Statistic title="批量结果" value={batchResults.length} />
          <Statistic title="命中弱口令" value={batchResults.filter((item) => item.weak).length} valueStyle={{ color: '#cf1322' }} />
        </Space>
      </div>

      <Row gutter={[16, 16]} align="stretch">
        <Col xs={24} xl={10}>
          <Card
            className="password-audit__panel password-audit__panel--single"
            title={<Space><KeyOutlined />单条检测</Space>}
            extra={<Button icon={<ReloadOutlined />} onClick={resetSingle}>重置</Button>}
          >
            <Form form={singleForm} layout="vertical">
              <Form.Item name="checkMode" label="检测形式">
                <Segmented block options={CHECK_MODE_OPTIONS} />
              </Form.Item>
              <Form.Item
                name="value"
                label={singleMode === 'ciphertext'
                  ? (isRsaAlgorithm(singleAlgorithm) ? 'RSA 加密密码' : '密文/哈希')
                  : '明文密码'}
                rules={[{ required: true, message: '请输入待检测内容' }]}
              >
                {singleMode === 'ciphertext' && isRsaAlgorithm(singleAlgorithm) ? (
                  <Input.TextArea
                    autoSize={{ minRows: 3, maxRows: 6 }}
                    placeholder="Base64 或 hex 格式的 RSA 加密密码"
                  />
                ) : (
                  <Input
                    prefix={<KeyOutlined />}
                    size="large"
                    placeholder={singleMode === 'ciphertext' ? 'hash 或密文 hex' : '明文密码'}
                  />
                )}
              </Form.Item>
              {renderCryptoFields(singleMode, singleAlgorithm)}
              <Button
                type="primary"
                block
                size="large"
                icon={<SearchOutlined />}
                loading={singleLoading}
                onClick={handleSingleCheck}
              >
                检测
              </Button>
            </Form>

            <div className={singleResult ? 'password-audit__single-result is-visible' : 'password-audit__single-result'}>
              {singleResult ? (
                <Descriptions bordered size="small" column={1}>
                  <Descriptions.Item label="结果">
                    {singleResult.weak
                      ? <Tag color="error" icon={<WarningOutlined />}>弱口令</Tag>
                      : <Tag color="success" icon={<CheckCircleOutlined />}>未命中</Tag>}
                  </Descriptions.Item>
                  <Descriptions.Item label="检测值">{singleResult.inputValue}</Descriptions.Item>
                  <Descriptions.Item label="命中明文">{singleResult.matchedPlaintext || '-'}</Descriptions.Item>
                  <Descriptions.Item label="说明">{singleResult.message}</Descriptions.Item>
                </Descriptions>
              ) : (
                <div className="password-audit__empty-result">
                  <SearchOutlined />
                  <Text type="secondary">等待检测</Text>
                </div>
              )}
            </div>
          </Card>
        </Col>

        <Col xs={24} xl={14}>
          <Card
            className="password-audit__panel password-audit__panel--batch"
            title={<Space><FileExcelOutlined />Excel 批量检测</Space>}
            extra={(
              <Space wrap>
                <Button
                  icon={<DownloadOutlined />}
                  loading={templateLoading}
                  onClick={handleDownloadTemplate}
                >
                  {batchMode === 'ciphertext' ? '下载密文模板' : '下载明文模板'}
                </Button>
                <Button icon={<ReloadOutlined />} onClick={resetBatch}>重置</Button>
              </Space>
            )}
          >
            <Form form={batchForm} layout="vertical">
              <Row gutter={12}>
                <Col xs={24} md={8}>
                  <Form.Item name="checkMode" label="检测形式">
                    <Segmented block options={CHECK_MODE_OPTIONS} />
                  </Form.Item>
                </Col>
                <Col xs={24} md={16}>
                  <Form.Item label="Excel 文件" required>
                    <Upload
                      accept=".xlsx"
                      maxCount={1}
                      beforeUpload={(file) => {
                        setBatchFile(file);
                        return false;
                      }}
                      onRemove={() => setBatchFile(null)}
                      fileList={batchFile ? [batchFile] : []}
                    >
                      <Button icon={<UploadOutlined />} className="password-audit__upload-button">上传 xlsx</Button>
                    </Upload>
                  </Form.Item>
                </Col>
              </Row>
              {renderCryptoFields(batchMode, batchAlgorithm, true)}
              <Space className="password-audit__batch-actions" wrap>
                <Button
                  type="primary"
                  size="large"
                  icon={<SearchOutlined />}
                  loading={batchLoading}
                  onClick={handleBatchCheck}
                >
                  批量检测
                </Button>
                <Button
                  size="large"
                  icon={<DownloadOutlined />}
                  loading={exportLoading}
                  disabled={!canExportPasswordAudits}
                  onClick={handleBatchExport}
                >
                  导出 Excel
                </Button>
              </Space>
            </Form>
          </Card>
        </Col>
      </Row>

      <Card
        className="password-audit__results"
        title={<Space><DatabaseOutlined />批量结果</Space>}
        extra={(
          <Space>
            <Tag color="error">弱口令 {batchResults.filter((item) => item.weak).length}</Tag>
            <Tag color="success">未命中 {batchResults.filter((item) => !item.weak).length}</Tag>
          </Space>
        )}
      >
        <Table
          rowKey={(record) => `${record.rowNo}-${record.account || record.inputValue}`}
          loading={batchLoading}
          columns={resultColumns}
          dataSource={batchResults}
          pagination={{ pageSize: 10, showSizeChanger: true }}
          scroll={{ x: 900 }}
        />
      </Card>
    </div>
  );
};

export default PasswordAuditManagement;
