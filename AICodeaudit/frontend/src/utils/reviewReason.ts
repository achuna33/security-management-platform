/**
 * review_reason 码表解析（TODO-113 遗留③）。
 *
 * 后端 forcedReviewReason v2 产出 `主码[;后缀归因]` 形态（如
 * `MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[validateFile]`），此前前端整串
 * 裸显内部码，人工复核台账无法直接读。此处映射为中文解释并保留原始码便于排查。
 */

const REVIEW_REASON_LABELS: Record<string, string> = {
  MODEL_UNCERTAIN_NOT_TERMINAL: '模型未给出终局结论',
  CONCLUSION_UNPARSEABLE: '模型结论无法解析',
  EVIDENCE_INCOMPLETE: '证据不完整',
  CONTEXT_TRUNCATED: '上下文被截断',
  FINDING_EVIDENCE_MISSING: '漏洞证据缺失',
  PLAN_MANDATORY_INCOMPLETE: '必检计划未完成',
  RELATED_METHOD_UNRESOLVED: '关联方法体缺失',
  REQUIRED_PROJECT_CODE_MISSING: '项目源码缺失',
};

const SUPPLEMENT_UNRESOLVED_PREFIX = 'SUPPLEMENT_UNRESOLVED[';

export function formatReviewReason(reason?: string | null): string {
  if (!reason || !reason.trim()) {
    return '';
  }
  const parts = reason.trim().split(';');
  const code = parts[0].trim();
  const main = REVIEW_REASON_LABELS[code] ?? code;
  const details: string[] = [];
  for (let i = 1; i < parts.length; i += 1) {
    const suffix = parts[i].trim();
    if (suffix.startsWith(SUPPLEMENT_UNRESOLVED_PREFIX) && suffix.endsWith(']')) {
      const methods = suffix.slice(
        SUPPLEMENT_UNRESOLVED_PREFIX.length,
        suffix.length - 1,
      );
      details.push(`补码链路未取到方法体（点名：${methods || '未知'}）`);
    } else if (suffix === 'SUPPLEMENT_EXHAUSTED') {
      details.push('已服务端补码并复审仍无法判定');
    } else if (suffix) {
      details.push(suffix);
    }
  }
  return details.length > 0 ? `${main}（${code}）｜${details.join('；')}` : `${main}（${code}）`;
}


/**
 * TODO-121 S5c：复核原因分桶（与后端 reviewReasonCode 同口径）。
 * supply=送码链路失败（可修，平台侧）；evidence=证据客观缺失（静态边界，人工裁决）；
 * uncertain=模型未决；parse=结论无法解析。
 */
export type ReviewBucket = 'supply' | 'evidence' | 'uncertain' | 'parse';

const REVIEW_BUCKET_LABELS: Record<ReviewBucket, string> = {
  supply: '送码缺口',
  evidence: '证据缺失',
  uncertain: '模型未决',
  parse: '无法解析',
};

export function reviewBucketOf(reason?: string | null): ReviewBucket {
  if (!reason || !reason.trim()) {
    return 'uncertain';
  }
  if (reason.includes('SUPPLEMENT_UNRESOLVED') || reason.includes('SUPPLEMENT_EXHAUSTED')) {
    return 'supply';
  }
  if (reason.includes('CONCLUSION_UNPARSEABLE')) {
    return 'parse';
  }
  if (reason.includes('MODEL_UNCERTAIN_NOT_TERMINAL')) {
    return 'uncertain';
  }
  return 'evidence';
}

export function reviewBucketLabel(bucket: ReviewBucket): string {
  return REVIEW_BUCKET_LABELS[bucket];
}
