/**
 * Webhook 回调地址校验（TODO-241 / OPS-19）：只要求是能解析的 http / https 地址。
 * 不用 antd 表单的 `type: 'url'`——它会拒绝私网 IP（127.x / 10.x / 192.168.x / 172.16~31.x）和个位数端口，
 * 而内网用「IP:端口」接收回调是常见部署。
 */
export const isHttpUrl = (value: string): boolean => {
  try {
    const parsed = new URL(value.trim());
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname);
  } catch {
    return false;
  }
};

export const webhookUrlValidator = (_: unknown, value: string) =>
  !value || isHttpUrl(value)
    ? Promise.resolve()
    : Promise.reject(new Error('请输入完整的 HTTP(S) 地址，例如 http://10.0.0.8:9000/hook'));
