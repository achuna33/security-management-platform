/**
 * 密钥类值的读取占位符（与后端 SystemSettingController / EnvVariableController 同文）。
 * 服务端不回显密钥：读到占位符 = 已配置；表单留空提交 = 保持原值。
 */
export const SENSITIVE_MASKED_VALUE = '【系统密钥，不予显示】';

export const isMaskedValue = (value: unknown): boolean =>
  typeof value === 'string' && value.trim() === SENSITIVE_MASKED_VALUE;
