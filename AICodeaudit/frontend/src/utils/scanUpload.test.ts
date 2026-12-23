import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  checkUploadSize,
  invalidateUploadLimit,
  loadUploadLimitBytes,
  MAX_UPLOAD_BYTES,
  peekUploadLimitBytes,
  readUploadErrorMessage,
  uploadScanArtifact,
} from './scanUpload';
import { fetchUploadLimit } from '../services/uploadLimit';

vi.mock('../services/uploadLimit', () => ({ fetchUploadLimit: vi.fn() }));
vi.mock('./fileContentHash', () => ({ sha256HexFromFile: vi.fn().mockResolvedValue('sha256') }));

const MB = 1024 * 1024;
const mockedFetchUploadLimit = vi.mocked(fetchUploadLimit);
const serverLimit = (maxSizeMb: number) => ({
  settingKey: 'upload.max-size-mb',
  maxSizeMb,
  maxSizeBytes: maxSizeMb * MB,
  hardLimitMb: 2048,
});

/** 现网案例：981MB 的代码包（aisite.zip） */
const aisiteZip = () => ({ name: 'aisite.zip', size: 1029142956 } as File);

describe('代码包上传前大小预检', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    invalidateUploadLimit();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('不超过上限：放行', () => {
    expect(checkUploadSize(new File(['x'], 'a.zip'), MAX_UPLOAD_BYTES)).toBeNull();
    expect(checkUploadSize({ size: MAX_UPLOAD_BYTES } as File, MAX_UPLOAD_BYTES)).toBeNull();
  });

  it('超过上限：文案带文件名、实际大小与上限', () => {
    const message = checkUploadSize(aisiteZip(), 500 * MB);
    expect(message).toContain('aisite.zip');
    expect(message).toContain('981.5MB');
    expect(message).toContain('500.0MB');
  });

  it('超限的包不发请求、不读内容（省掉整包上传后被服务端 413 拒掉）', async () => {
    mockedFetchUploadLimit.mockResolvedValue(serverLimit(500));
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const file = {
      ...aisiteZip(),
      arrayBuffer: () => {
        throw new Error('超限的包不应被读取');
      },
    } as unknown as File;

    await expect(uploadScanArtifact(file)).rejects.toThrow('超过代码包大小上限 500.0MB');
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe('平台上限的加载、缓存与失效', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    invalidateUploadLimit();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('没加载过时同步值按兜底值（与服务端硬上限同口径）', () => {
    expect(peekUploadLimitBytes()).toBe(MAX_UPLOAD_BYTES);
  });

  it('按服务端给的上限预检，并供同步读取', async () => {
    mockedFetchUploadLimit.mockResolvedValue(serverLimit(500));

    await loadUploadLimitBytes();

    expect(peekUploadLimitBytes()).toBe(500 * MB);
    expect(checkUploadSize(aisiteZip())).toContain('500.0MB');
  });

  it('取不到上限（接口失败 / 响应无效）时按兜底值放行，不堵死上传入口', async () => {
    mockedFetchUploadLimit.mockRejectedValue(new Error('network'));
    expect(await loadUploadLimitBytes()).toBe(MAX_UPLOAD_BYTES);

    invalidateUploadLimit();
    mockedFetchUploadLimit.mockResolvedValue({ ...serverLimit(500), maxSizeBytes: Number.NaN });
    expect(await loadUploadLimitBytes()).toBe(MAX_UPLOAD_BYTES);
  });

  it('并发加载只打一次后端；设置页保存后失效，下一次重新取', async () => {
    mockedFetchUploadLimit.mockResolvedValue(serverLimit(500));

    await Promise.all([loadUploadLimitBytes(), loadUploadLimitBytes(), loadUploadLimitBytes()]);
    expect(mockedFetchUploadLimit).toHaveBeenCalledTimes(1);

    invalidateUploadLimit();
    mockedFetchUploadLimit.mockResolvedValue(serverLimit(2048));
    expect(await loadUploadLimitBytes()).toBe(2048 * MB);
    expect(mockedFetchUploadLimit).toHaveBeenCalledTimes(2);
    expect(peekUploadLimitBytes()).toBe(2048 * MB);
  });
});

describe('上传失败响应 → 可展示文案', () => {
  it('统一失败体：取 message', async () => {
    const response = new Response(
      JSON.stringify({ success: false, errorCode: 'PAYLOAD_TOO_LARGE', message: '代码包 981.5MB 超过平台上限 500MB（可在「平台设置 → 上传限制」调整）' }),
      { status: 413 },
    );
    expect(await readUploadErrorMessage(response)).toContain('平台设置');
  });

  it('非 JSON 的 413（网关 nginx 超限页）：按状态码兜底，不抛 SyntaxError', async () => {
    const response = new Response('<html><body>413 Request Entity Too Large</body></html>', { status: 413 });
    expect(await readUploadErrorMessage(response)).toContain('代码包超过平台的大小上限');
    expect(await readUploadErrorMessage(response)).toContain('平台设置 → 上传限制');
  });

  it('非 JSON 的其它状态：带上状态码', async () => {
    const response = new Response('<html>502 Bad Gateway</html>', { status: 502 });
    expect(await readUploadErrorMessage(response)).toBe('上传失败（HTTP 502）');
  });
});
