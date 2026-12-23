import { sha256HexFromFile } from './fileContentHash';
import { fetchUploadLimit } from '../services/uploadLimit';

/**
 * 扫描页可上传的代码包格式：与扫描配置页（ProjectConfig）同一份清单，文案与 accept 保持一致。
 * 与后端上传白名单同口径（backend-scan-orch `utils/archive/ArchiveTypeUtil`：zip / rar / 7z / tar 系 / jar / war / ear / apk / aar）。
 */
export const SCAN_UPLOAD_ACCEPT = '.zip,.rar,.jar,.war,.ear,.apk,.aar,.tar,.tar.gz,.tgz,.tar.bz2,.tbz2,.tar.xz,.txz,.7z';

/**
 * 预检的兜底值（字节）：取不到平台上限时（接口失败、未登录）用它，与后端硬上限
 * spring.servlet.multipart.max-file-size（backend application.properties）同口径。
 * 真正生效的上限由「平台设置 → 上传限制」决定，通过 loadUploadLimitBytes() 取得；
 * 预检只是省掉白传，服务端始终按平台设置判定（超限回 413）。
 */
export const MAX_UPLOAD_BYTES = 2048 * 1024 * 1024;

export type ScanUploadResponse = {
  /** 文件 uuid：之后按它取目录结构、发起扫描 */
  filename: string;
  originalFilename: string;
  filePath: string;
  size: number;
  contentSha256?: string;
};

const UPLOAD_LIMIT_TTL_MS = 30_000;

let cachedLimit: { at: number; bytes: number } | null = null;
let inFlight: Promise<number> | null = null;

/**
 * 平台上限（字节）：模块级共享缓存 + 在途请求合并（同 hooks/useEngineCapabilities）。
 * 取不到时按兜底值放行并交给服务端判定——预检拿不到数不该把上传入口堵死。
 */
export const loadUploadLimitBytes = (): Promise<number> => {
  if (cachedLimit && Date.now() - cachedLimit.at < UPLOAD_LIMIT_TTL_MS) {
    return Promise.resolve(cachedLimit.bytes);
  }
  if (!inFlight) {
    inFlight = fetchUploadLimit()
      .then((limit) => {
        if (!limit || !Number.isFinite(limit.maxSizeBytes) || limit.maxSizeBytes <= 0) {
          throw new Error('上传上限响应无效');
        }
        cachedLimit = { at: Date.now(), bytes: limit.maxSizeBytes };
        return limit.maxSizeBytes;
      })
      .catch(() => MAX_UPLOAD_BYTES)
      .finally(() => {
        inFlight = null;
      });
  }
  return inFlight;
};

/** 同步取已缓存的上限；没加载过或已过期按兜底值。给不能 await 的同步事件处理用。 */
export const peekUploadLimitBytes = (): number =>
  cachedLimit && Date.now() - cachedLimit.at < UPLOAD_LIMIT_TTL_MS ? cachedLimit.bytes : MAX_UPLOAD_BYTES;

/** 设置页保存成功后调用：下一次预检立即用新值（其它页面最迟在下一次缓存过期后跟上）。 */
export const invalidateUploadLimit = (): void => {
  cachedLimit = null;
};

const formatMegabytes = (bytes: number): string => `${(bytes / (1024 * 1024)).toFixed(1)}MB`;

/** 上传前预检：超限返回可直接展示的文案，合规返回 null。 */
export const checkUploadSize = (file: File, maxBytes: number = peekUploadLimitBytes()): string | null => {
  if (file.size <= maxBytes) return null;
  return `「${file.name}」${formatMegabytes(file.size)} 超过代码包大小上限 ${formatMegabytes(maxBytes)}，请精简代码包（去掉无关依赖、日志、二进制文件）后重试`;
};

/**
 * 上传接口失败响应 → 可展示文案。统一失败体取 message；非 JSON 响应体（如网关 nginx 超限直接回的 413 页）
 * 按 HTTP 状态码兜底，避免 response.json() 抛 SyntaxError 把真实原因盖掉。
 */
export const readUploadErrorMessage = async (response: Response, fallback = '上传失败'): Promise<string> => {
  let message: string | undefined;
  try {
    const data = JSON.parse(await response.text()) as { message?: string; error?: string } | null;
    message = data?.message || data?.error || undefined;
  } catch {
    // 非 JSON 响应体：走下面的状态码兜底
  }
  if (message) return message;
  // 网关层超限（nginx client_max_body_size）时平台上限多半已到顶，不指引「可调整」，只指明上限在哪看
  if (response.status === 413) return '代码包超过平台的大小上限（上限见「平台设置 → 上传限制」）';
  return `${fallback}（HTTP ${response.status}）`;
};

/**
 * 上传代码包到 /api/files/upload（带 SHA-256 校验），成功返回文件 uuid。
 * 这个接口是 FormData 直传，不走统一的请求封装，所以单独放在这里，
 * 给扫描面板与概览的首扫空状态两处入口共用。
 */
export const uploadScanArtifact = async (file: File): Promise<ScanUploadResponse> => {
  const sizeError = checkUploadSize(file, await loadUploadLimitBytes());
  if (sizeError) {
    throw new Error(sizeError);
  }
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
  if (!response.ok) {
    throw new Error(await readUploadErrorMessage(response));
  }
  return (await response.json()) as ScanUploadResponse;
};
