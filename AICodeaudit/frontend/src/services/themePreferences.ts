import { get, getPublic, put } from '../utils/api';
import { DEFAULT_SKIN_ID, isSkinId, type SkinId } from '../themes';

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
export const DEFAULT_SYSTEM_ICON = '/system-icon.png';

export async function fetchUiConfig(): Promise<UiConfig> {
  try {
    const config = await getPublic<UiConfig>('/api/system/ui-config');
    return {
      defaultSkin: config.defaultSkin || 'default-light',
      systemTitle: config.systemTitle?.trim() || DEFAULT_SYSTEM_TITLE,
      systemIconUrl: config.systemIconUrl?.trim() || DEFAULT_SYSTEM_ICON,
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
  return body.systemIconUrl || DEFAULT_SYSTEM_ICON;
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
