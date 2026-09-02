/** Shared role capability labels/colors for vuln-ops UI. */

export type RoleCapability = 'admin' | 'auditor' | 'developer' | 'user';

export const CAPABILITY_OPTIONS: { value: RoleCapability; label: string }[] = [
  { value: 'auditor', label: '安全人员（漏洞治理与安全审计）' },
  { value: 'developer', label: '开发人员（处理指派漏洞）' },
  { value: 'user', label: '需求人员（需求评审与安全设计）' },
];

export function capabilityLabel(capability?: string): string {
  switch (capability) {
    case 'admin':
      return '管理员';
    case 'auditor':
      return '安全人员';
    case 'developer':
      return '开发人员';
    case 'user':
      return '需求人员';
    default:
      return capability || '-';
  }
}

export function capabilityColor(capability?: string): string {
  switch (capability) {
    case 'admin':
      return '#1890ff';
    case 'auditor':
      return '#fa8c16';
    case 'developer':
      return '#52c41a';
    case 'user':
      return '#666';
    default:
      return '#666';
  }
}
