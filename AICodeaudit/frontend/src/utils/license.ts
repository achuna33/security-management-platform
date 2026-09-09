export interface LicenseStatus {
  valid: boolean;
  reason?: string;
  message?: string;
  customer?: string;
  licenseId?: string;
  expiresAt?: string;
  daysRemaining?: number;
}

export interface LicenseUploadResult {
  ok: boolean;
  status?: number;
  body: Record<string, unknown>;
}

let cachedStatus: LicenseStatus | null = null;

export function invalidateLicenseStatusCache(): void {
  cachedStatus = null;
}

export async function fetchLicenseStatus(): Promise<LicenseStatus> {
  if (cachedStatus) {
    return cachedStatus;
  }
  const res = await fetch('/api/license/status');
  if (!res.ok) {
    cachedStatus = { valid: false, reason: 'UNKNOWN', message: '无法获取授权状态' };
    return cachedStatus;
  }
  cachedStatus = await res.json();
  return cachedStatus;
}

export async function uploadLicenseFile(
  file: File,
  options?: { token?: string | null },
): Promise<LicenseUploadResult> {
  const form = new FormData();
  form.append('file', file);

  const headers: Record<string, string> = {};
  const token = options?.token?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch('/api/license/upload', {
    method: 'POST',
    headers,
    body: form,
  });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { ok: res.ok, status: res.status, body };
}

export function formatLicenseUploadError(body: Record<string, unknown>): string {
  const message = typeof body.message === 'string' ? body.message : '';
  const error = typeof body.error === 'string' ? body.error : '';
  return message || error || '上传失败';
}

export function isLicenseError(body: unknown): boolean {
  if (!body || typeof body !== 'object') return false;
  const b = body as { error?: string; errorCode?: string };
  // 优先 errorCode；过渡期兼容旧字段 error（errors-and-conventions 删除时序）
  return b.errorCode === 'LICENSE_REQUIRED' || b.error === 'LICENSE_REQUIRED';
}
