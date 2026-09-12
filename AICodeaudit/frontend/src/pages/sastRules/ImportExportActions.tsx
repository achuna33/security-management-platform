/**
 * 规则导入/导出操作条：导出下载 JSON 产物；导入支持「覆盖 / 跳过已存在」两种策略，
 * 选中策略后立即弹出文件选择器（沿用既有交互）。
 */
import React, { useRef, useState } from 'react';
import { Button, Select, Space, Tooltip, Typography, Upload } from 'antd';
import type { UploadProps } from 'antd';
import { DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { exportSastRulesToFile, importSastRules } from '../../services/sastRuleService';
import type { RuleImportMode } from '../../types/sastRule';
import type { RuleMessageApi } from './constants';

const { Text } = Typography;

interface ImportExportActionsProps {
  messageApi: RuleMessageApi;
  onImported: () => void;
}

const ImportExportActions: React.FC<ImportExportActionsProps> = ({ messageApi, onImported }) => {
  const [importMode, setImportMode] = useState<RuleImportMode>('overwrite');
  const importModeRef = useRef<RuleImportMode>('overwrite');
  const uploadTriggerRef = useRef<HTMLButtonElement | null>(null);

  const handleExport = async () => {
    try {
      await exportSastRulesToFile();
      messageApi.success('规则导出成功');
    } catch {
      messageApi.error('规则导出失败');
    }
  };

  const importUploadProps: UploadProps = {
    maxCount: 1,
    showUploadList: false,
    accept: '.json,application/json',
    customRequest: async (options) => {
      const { file, onSuccess, onError } = options;
      try {
        const data = await importSastRules(file as File, importModeRef.current);
        if (!data.success) {
          throw new Error(data.message || '导入失败');
        }
        const modeLabel = importModeRef.current === 'add' ? '跳过已存在' : '覆盖';
        const summary = `新增 ${data.created || 0}，更新 ${data.updated || 0}，跳过 ${data.skipped || 0}`;
        messageApi.success(`规则导入成功（策略：${modeLabel}，${summary}）`);
        if (Array.isArray(data.errors) && data.errors.length > 0) {
          messageApi.warning(`部分记录导入失败：${data.errors[0]}`);
        }
        onImported();
        onSuccess?.(data);
      } catch (err) {
        messageApi.error((err as Error).message || '规则导入失败');
        onError?.(err as Error);
      }
    },
  };

  return (
    <>
      <Button icon={<DownloadOutlined />} onClick={handleExport}>
        导出规则
      </Button>
      <Space.Compact>
        <Select
          value={importMode}
          style={{ width: 120 }}
          onChange={(value) => {
            const selected = value as RuleImportMode;
            setImportMode(selected);
            importModeRef.current = selected;
            // 选中策略后立即弹出文件选择器
            setTimeout(() => uploadTriggerRef.current?.click(), 0);
          }}
          options={[
            { value: 'overwrite', label: '覆盖' },
            { value: 'add', label: '跳过已存在' },
          ]}
        />
        <Upload {...importUploadProps}>
          <Button ref={uploadTriggerRef} icon={<UploadOutlined />}>
            导入规则
          </Button>
        </Upload>
      </Space.Compact>
      <Tooltip title="覆盖：同名规则会更新；跳过已存在：同名规则会跳过，仅新增不存在规则。">
        <Text type="secondary">覆盖策略</Text>
      </Tooltip>
    </>
  );
};

export default ImportExportActions;
