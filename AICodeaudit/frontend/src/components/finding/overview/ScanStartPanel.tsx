import React, { useRef, useState } from 'react';
import { Alert, Button, Typography } from 'antd';
import { InboxOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { SCAN_UPLOAD_ACCEPT, uploadScanArtifact } from '../../../utils/scanUpload';
import { INTEGRITY_PRINCIPLE } from './overviewModel';
import { useOverviewStyles } from './overviewStyles';

export type ScanStartPanelProps = {
  /** 项目是否开启 AI 审计：开启时扫描在 AI 审计工作台发起，这里只给去向；关闭时在这里直接上传。 */
  aiAuditEnabled: boolean;
  /** 去发起扫描（开了 AI 审计的项目去工作台，否则打开扫描面板）。 */
  onStartScan?: () => void;
  /**
   * 上传成功后把制品交给扫描面板（filename 是文件 uuid）：扫描面板随即打开，可以直接发起。
   * 不传时这里不放上传区，只说明怎么开始。
   */
  onArtifactUploaded?: (filename: string) => void;
};

/**
 * ① 首扫空状态：这个项目还没有扫描结果。
 * 这是起点不是死路——开了 AI 审计的项目一键去工作台发起；没开的项目把代码包拖进来，
 * 上传完就进扫描面板。不再出现「未找到可用的扫描任务」加一个「重试」。
 */
export default function ScanStartPanel(props: ScanStartPanelProps): React.JSX.Element {
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();
  const { aiAuditEnabled, onStartScan, onArtifactUploaded } = props;
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const handleFile = async (file: File): Promise<void> => {
    setUploading(true);
    setError(null);
    try {
      const uploaded = await uploadScanArtifact(file);
      onArtifactUploaded?.(uploaded.filename);
    } catch (err) {
      setError(err instanceof Error ? err.message : '上传失败');
    } finally {
      setUploading(false);
    }
  };

  let body: React.ReactNode;
  if (aiAuditEnabled || !onArtifactUploaded) {
    body = (
      <>
        <Typography.Text type="secondary" style={styles.muted}>
          {aiAuditEnabled
            ? '扫描在 AI 审计工作台发起，首次发起会自动完成静态扫描。'
            : '到扫描面板上传代码包后开始第一次扫描。'}
        </Typography.Text>
        {onStartScan && (
          <div>
            <Button type="primary" onClick={onStartScan}>
              {aiAuditEnabled ? '去发起扫描' : '开始第一次扫描'}
            </Button>
          </div>
        )}
      </>
    );
  } else {
    body = (
      <>
        <Typography.Text type="secondary" style={styles.muted}>
          上传后会打开扫描面板，确认后开始第一次扫描。
        </Typography.Text>
        <div
          role="button"
          tabIndex={0}
          aria-label="上传代码包"
          data-testid="scan-start-upload"
          style={{
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: 4,
            padding: '28px 16px',
            border: `1px dashed ${tokens.color.border.default}`,
            borderRadius: tokens.radius.md,
            cursor: uploading ? 'wait' : 'pointer',
            opacity: uploading ? 0.6 : 1,
          }}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            const file = event.dataTransfer.files?.[0];
            if (file) void handleFile(file);
          }}
        >
          <input
            ref={inputRef}
            type="file"
            accept={SCAN_UPLOAD_ACCEPT}
            style={{ display: 'none' }}
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = '';
              if (file) void handleFile(file);
            }}
          />
          <InboxOutlined style={{ fontSize: 30, color: tokens.color.text.tertiary }} />
          <Typography.Text strong>{uploading ? '正在上传…' : '把代码包拖到这里，或点击选择文件'}</Typography.Text>
          <Typography.Text type="secondary" style={styles.muted}>
            支持 zip、rar、7z、tar 压缩包，以及 jar、war 等制品
          </Typography.Text>
        </div>
      </>
    );
  }

  return (
    <section style={styles.section} data-testid="scan-start-panel">
      <div style={styles.sectionHead}>
        <span style={styles.index}>①</span>
        <h3 style={styles.sectionTitle}>扫描完整性</h3>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <Typography.Text strong>这个项目还没有扫描结果。</Typography.Text>
        {body}
        {error && <Alert type="error" showIcon title={`上传失败：${error}`} />}
        <Typography.Text style={{ ...styles.principle, fontSize: 12 }}>{INTEGRITY_PRINCIPLE}</Typography.Text>
      </div>
    </section>
  );
}
