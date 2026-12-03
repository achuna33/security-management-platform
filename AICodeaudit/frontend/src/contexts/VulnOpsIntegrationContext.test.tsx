import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get, getToken } from '../utils/api';
import { VulnOpsIntegrationProvider, useVulnOpsIntegration } from './VulnOpsIntegrationContext';

vi.mock('../utils/api', () => ({ get: vi.fn(), getToken: vi.fn() }));

function Probe() {
  const { configured, loading } = useVulnOpsIntegration();
  return (
    <div data-testid="state">
      {loading ? 'loading' : configured ? 'configured' : 'not-configured'}
    </div>
  );
}

const state = () => screen.getByTestId('state').textContent;
const fire = async (event: string) => {
  await act(async () => {
    window.dispatchEvent(new Event(event));
  });
};

describe('漏洞运营集成状态随登录态刷新（TODO-241）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  afterEach(() => {
    cleanup();
  });

  it('在登录页加载时没有登录态：先记为未配置，登录成功后重新取', async () => {
    vi.mocked(getToken).mockReturnValue(null);
    vi.mocked(get).mockResolvedValue({ configured: true });
    render(<VulnOpsIntegrationProvider><Probe /></VulnOpsIntegrationProvider>);
    expect(state()).toBe('not-configured');
    expect(get).not.toHaveBeenCalled();

    // 登录页不整页刷新，只派发 auth-login
    vi.mocked(getToken).mockReturnValue('token-of-next-user');
    await fire('auth-login');
    await waitFor(() => expect(state()).toBe('configured'));
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('退出登录后回到未配置，不沿用上一位用户的结论', async () => {
    vi.mocked(getToken).mockReturnValue('token');
    vi.mocked(get).mockResolvedValue({ configured: true });
    render(<VulnOpsIntegrationProvider><Probe /></VulnOpsIntegrationProvider>);
    await waitFor(() => expect(state()).toBe('configured'));

    vi.mocked(getToken).mockReturnValue(null);
    await fire('authz-updated');
    await waitFor(() => expect(state()).toBe('not-configured'));
    expect(get).toHaveBeenCalledTimes(1);
  });
});
