/** 漏洞列表状态流转（与后端 VulnerabilityStatus 保持一致；ignored 须走审批） */
export const VULN_STATUS_TRANSITIONS: Record<string, string[]> = {
  open: ['in_progress', 'pending_verify'],
  in_progress: ['pending_verify', 'open'],
  pending_verify: ['closed', 'in_progress'],
  closed: [],
  ignored: [],
};

export const getAllowedNextStatuses = (fromStatus?: string): string[] => {
  const key = fromStatus || 'open';
  return VULN_STATUS_TRANSITIONS[key] || [];
};
