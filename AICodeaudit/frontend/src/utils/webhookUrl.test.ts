import { describe, expect, it } from 'vitest';
import { isHttpUrl, webhookUrlValidator } from './webhookUrl';

describe('Webhook 回调地址校验（TODO-241 / OPS-19）', () => {
  it('允许内网 IP、个位数端口与内部域名', () => {
    expect(isHttpUrl('http://127.0.0.1:9/v1/hook')).toBe(true);
    expect(isHttpUrl('http://192.0.2.1:9/hook')).toBe(true);
    expect(isHttpUrl('http://10.0.0.8:9000/hook')).toBe(true);
    expect(isHttpUrl('http://ops-test.test:9/hook')).toBe(true);
    expect(isHttpUrl('https://ops-test.test/hook')).toBe(true);
  });

  it('拒绝非 http(s) 与不完整的地址', () => {
    expect(isHttpUrl('ftp://example.com/hook')).toBe(false);
    expect(isHttpUrl('example.com/hook')).toBe(false);
    expect(isHttpUrl('not a url')).toBe(false);
    expect(isHttpUrl('http://')).toBe(false);
  });

  it('表单校验器：空值交给必填规则，非法值给出可照抄的示例', async () => {
    await expect(webhookUrlValidator(undefined, '')).resolves.toBeUndefined();
    await expect(webhookUrlValidator(undefined, 'abc')).rejects.toThrow(/10\.0\.0\.8:9000/);
  });
});
