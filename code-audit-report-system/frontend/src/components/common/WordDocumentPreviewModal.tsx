import React, { useEffect, useRef, useState } from 'react';
import { Alert, Modal, Spin } from 'antd';
import { renderAsync } from 'docx-preview';
import { vulnerabilityApi } from '../../services/api';
import { isDocFile, isDocxFile, isWordDocument } from '../../utils/wordDocument';
import './WordDocumentPreviewModal.css';

export interface WordPreviewTarget {
  fileName: string;
  vulnerabilityId?: string;
  fileId?: number;
  localFile?: File;
}

interface WordDocumentPreviewModalProps {
  open: boolean;
  target: WordPreviewTarget | null;
  onClose: () => void;
}

const WordDocumentPreviewModal: React.FC<WordDocumentPreviewModalProps> = ({
  open,
  target,
  onClose,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [htmlPreview, setHtmlPreview] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !target) {
      setError(null);
      setHtmlPreview(null);
      if (containerRef.current) {
        containerRef.current.innerHTML = '';
      }
      return;
    }

    const { fileName, vulnerabilityId, fileId, localFile } = target;

    if (!isWordDocument(fileName)) {
      setError('仅支持 .doc 和 .docx 格式预览');
      return;
    }

    let cancelled = false;

    const loadPreview = async () => {
      setLoading(true);
      setError(null);
      setHtmlPreview(null);
      if (containerRef.current) {
        containerRef.current.innerHTML = '';
      }

      try {
        if (isDocxFile(fileName)) {
          let blob: Blob;
          if (localFile) {
            blob = localFile;
          } else if (vulnerabilityId && fileId != null) {
            blob = await vulnerabilityApi.fetchAttachmentBlob(vulnerabilityId, fileId);
          } else {
            throw new Error('无法加载文档');
          }

          if (cancelled || !containerRef.current) return;

          try {
            await renderAsync(blob, containerRef.current, undefined, {
              className: 'docx-preview-wrapper',
              inWrapper: true,
              ignoreWidth: false,
              ignoreHeight: false,
            });
          } catch {
            if (!vulnerabilityId || fileId == null) {
              throw new Error('文档渲染失败');
            }
            const html = await vulnerabilityApi.fetchAttachmentPreviewHtml(vulnerabilityId, fileId);
            if (!cancelled) {
              setHtmlPreview(html);
            }
          }
          return;
        }

        if (isDocFile(fileName)) {
          if (localFile) {
            throw new Error('.doc 格式需保存漏洞后再预览');
          }
          if (!vulnerabilityId || fileId == null) {
            throw new Error('无法加载文档');
          }

          const html = await vulnerabilityApi.fetchAttachmentPreviewHtml(vulnerabilityId, fileId);
          if (!cancelled) {
            setHtmlPreview(html);
          }
        }
      } catch (previewError: any) {
        if (!cancelled) {
          setError(previewError.message || '预览失败');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    loadPreview();

    return () => {
      cancelled = true;
    };
  }, [open, target]);

  return (
    <Modal
      title={target ? `预览：${target.fileName}` : '文档预览'}
      open={open}
      onCancel={onClose}
      footer={null}
      width="90%"
      style={{ top: 24 }}
      destroyOnClose
      className="word-document-preview-modal"
    >
      <div className="word-document-preview-body">
        {loading && (
          <div className="word-document-preview-loading">
            <Spin tip="正在加载文档..." />
          </div>
        )}
        {error && (
          <Alert type="error" showIcon message={error} style={{ marginBottom: 16 }} />
        )}
        {htmlPreview && (
          <div
            className="word-doc-html-preview"
            dangerouslySetInnerHTML={{ __html: htmlPreview }}
          />
        )}
        <div
          ref={containerRef}
          className="word-docx-preview-container"
          style={{ display: htmlPreview ? 'none' : 'block' }}
        />
      </div>
    </Modal>
  );
};

export default WordDocumentPreviewModal;
