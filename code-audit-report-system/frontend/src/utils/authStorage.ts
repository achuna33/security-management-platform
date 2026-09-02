import { getAuthTokenPrefix } from '../config/embedConfig';

export interface AuthTokens {
  token: string;
  refreshToken: string;
  expiresIn: number;
}

const tokenKey = () => `${getAuthTokenPrefix()}token`;
const refreshTokenKey = () => `${getAuthTokenPrefix()}refreshToken`;
const tokenExpiresAtKey = () => `${getAuthTokenPrefix()}tokenExpiresAt`;

export const saveAuthTokens = ({ token, refreshToken, expiresIn }: AuthTokens) => {
  localStorage.setItem(tokenKey(), token);
  localStorage.setItem(refreshTokenKey(), refreshToken);
  const expiresAt = Date.now() + expiresIn * 1000;
  localStorage.setItem(tokenExpiresAtKey(), String(expiresAt));
  window.dispatchEvent(new Event('tokenChange'));
};

export const clearAuthTokens = () => {
  localStorage.removeItem(tokenKey());
  localStorage.removeItem(refreshTokenKey());
  localStorage.removeItem(tokenExpiresAtKey());
  window.dispatchEvent(new Event('tokenChange'));
};

export const getAccessToken = () => localStorage.getItem(tokenKey());
export const getRefreshToken = () => localStorage.getItem(refreshTokenKey());
export const hasAccessToken = () => !!getAccessToken();

export const isAccessTokenExpiringSoon = (bufferMs = 5 * 60 * 1000) => {
  const expiresAt = Number(localStorage.getItem(tokenExpiresAtKey()) || 0);
  if (!expiresAt) {
    return false;
  }
  return Date.now() >= expiresAt - bufferMs;
};
