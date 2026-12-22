import { get, getPublic, put } from '../utils/api';
import { isSkinId, type SkinId } from '../themes';

export type UserProfileWithSkin = {
  id: number;
  username: string;
  email: string;
  role: string;
  status: string;
  uiSkin?: string | null;
};

export type UiConfig = {
  defaultSkin: string;
  systemTitle: string;
  systemIconUrl: string;
};

export const DEFAULT_SYSTEM_TITLE = '随影·代码审计系统';
export const DEFAULT_SYSTEM_ICON_PATH = '/system-icon.png';
// 静态图没有 Cache-Control，浏览器会按启发式缓存继续用旧图；更换默认图标时递增 v（index.html 的 favicon 同步改）
export const DEFAULT_SYSTEM_ICON = `${DEFAULT_SYSTEM_ICON_PATH}?v=2`;

/**
 * 后端可能回传不带版本号的默认路径（来自常量，或库里存的旧值），统一归一到带版本号的地址；自定义图标原样保留。
 */
export function resolveSystemIconUrl(url: string | null | undefined): string {
  const trimmed = url?.trim() ?? '';
  if (!trimmed) {
    return DEFAULT_SYSTEM_ICON;
  }
  const [path] = trimmed.split(/[?#]/, 1);
  return path === DEFAULT_SYSTEM_ICON_PATH ? DEFAULT_SYSTEM_ICON : trimmed;
}

export async function fetchUiConfig(): Promise<UiConfig> {
  try {
    const config = await getPublic<UiConfig>('/api/system/ui-config');
    return {
      defaultSkin: config.defaultSkin || 'default-light',
      systemTitle: config.systemTitle?.trim() || DEFAULT_SYSTEM_TITLE,
      systemIconUrl: resolveSystemIconUrl(config.systemIconUrl),
    };
  } catch {
    return {
      defaultSkin: 'default-light',
      systemTitle: DEFAULT_SYSTEM_TITLE,
      systemIconUrl: DEFAULT_SYSTEM_ICON,
    };
  }
}

export async function fetchSystemDefaultSkin(): Promise<SkinId | null> {
  try {
    const config = await fetchUiConfig();
    if (config.defaultSkin && isSkinId(config.defaultSkin)) {
      return config.defaultSkin;
    }
  } catch {
    // ignore — fall back to hardcoded default
  }
  return null;
}

export async function updateSystemTitle(title: string): Promise<void> {
  await put('/api/system-settings/batch', { 'ui.systemTitle': title.trim() });
}

export async function uploadSystemIcon(file: File): Promise<string> {
  const token = localStorage.getItem('token');
  const formData = new FormData();
  formData.append('file', file);
  const response = await fetch('/api/system/ui-icon', {
    method: 'POST',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: formData,
  });
  if (!response.ok) {
    let message = '图标上传失败';
    try {
      const body = await response.json();
      if (body?.error) message = body.error;
    } catch {
      // ignore
    }
    throw new Error(message);
  }
  const body = await response.json() as { systemIconUrl?: string };
  return body.systemIconUrl || '/api/system/ui-icon';
}

export async function resetSystemIcon(): Promise<string> {
  const body = await delJson<{ systemIconUrl?: string }>('/api/system/ui-icon');
  return resolveSystemIconUrl(body.systemIconUrl);
}

async function delJson<T>(url: string): Promise<T> {
  const token = localStorage.getItem('token');
  const response = await fetch(url, {
    method: 'DELETE',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!response.ok) {
    throw new Error('请求失败');
  }
  return response.json();
}

export async function updateSystemDefaultSkin(skinId: SkinId): Promise<void> {
  await put('/api/system-settings/batch', { 'ui.defaultSkin': skinId });
}

export async function fetchUserUiSkin(): Promise<SkinId | null> {
  try {
    const token = localStorage.getItem('token');
    if (!token) return null;
    const profile = await get<UserProfileWithSkin>('/api/users/me');
    if (profile.uiSkin && isSkinId(profile.uiSkin)) {
      return profile.uiSkin;
    }
  } catch {
    // ignore — fall back to localStorage
  }
  return null;
}

export async function syncUserUiSkin(skinId: SkinId): Promise<void> {
  const token = localStorage.getItem('token');
  if (!token) return;
  try {
    await put('/api/users/me/ui-skin', { uiSkin: skinId });
  } catch {
    // ignore — local preference still applied
  }
}
