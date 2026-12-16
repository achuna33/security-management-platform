import { sha256HexFromFile } from './fileContentHash';

/**
 * 扫描页可上传的代码包格式：与扫描配置页（ProjectConfig）同一份清单，文案与 accept 保持一致。
 * 与后端上传白名单同口径（backend-scan-orch `utils/archive/ArchiveTypeUtil`：zip / rar / 7z / tar 系 / jar / war / ear / apk / aar）。
 */
export const SCAN_UPLOAD_ACCEPT = '.zip,.rar,.jar,.war,.ear,.apk,.aar,.tar,.tar.gz,.tgz,.tar.bz2,.tbz2,.tar.xz,.txz,.7z';

export type ScanUploadResponse = {
  /** 文件 uuid：之后按它取目录结构、发起扫描 */
  filename: string;
  originalFilename: string;
  filePath: string;
  size: number;
  contentSha256?: string;
};

/**
 * 上传代码包到 /api/files/upload（带 SHA-256 校验），成功返回文件 uuid。
 * 这个接口是 FormData 直传，不走统一的请求封装，所以单独放在这里，
 * 给扫描面板与概览的首扫空状态两处入口共用。
 */
export const uploadScanArtifact = async (file: File): Promise<ScanUploadResponse> => {
  const expectedSha256 = await sha256HexFromFile(file);
  const formData = new FormData();
  formData.append('file', file);
  formData.append('expectedSha256', expectedSha256);
  const response = await fetch('/api/files/upload', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
    },
    body: formData,
  });
  const data = (await response.json()) as ScanUploadResponse & { error?: string; message?: string };
  if (!response.ok) {
    throw new Error(data.message || data.error || '上传失败');
  }
  return data;
};
