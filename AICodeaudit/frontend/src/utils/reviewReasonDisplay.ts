/**
 * 复核原因（review_reason）的用户可读展示：中文译文做正文，原始码只在悬停时可见。
 *
 * formatReviewReason 的输出形如「中文译文（CODE）｜详情」——译文已翻译，但括注里
 * 仍带内部码（如 MODEL_UNCERTAIN_NOT_TERMINAL）。这里把两者拆开：页面只把译文当
 * 正文，并在前面带上分桶标签；未映射到中文的内部码片段不丢弃，但标记出来，
 * 由渲染方降为次要颜色。
 */
import { formatReviewReason, reviewBucketLabel, reviewBucketOf } from './reviewReason';

export interface ReasonTextSegment {
  text: string;
  /** true = 未映射到中文的内部码，渲染时用次要颜色 */
  isCode: boolean;
}

export interface ReviewReasonDisplay {
  /** 分桶标签：送码缺口 / 证据缺失 / 模型未决 / 无法解析 / 审计失败 */
  bucketLabel: string;
  /** 译文片段（已去掉括注的主码） */
  segments: ReasonTextSegment[];
  /** 原始原因码，供悬停排查，不直接当正文展示 */
  rawCode: string;
}

/** 主码括注：紧贴「｜」或行尾的「（CODE）」，CODE 可带 [错误码] */
const TRAILING_CODE_GROUP = /（([A-Z][A-Z0-9_]*(?:\[[^\]]*\])?)）(?=｜|$)/;
/** 译文与括注完全相同（原因本身是自由文本时 formatReviewReason 的兜底形态） */
const REDUNDANT_GROUP = /^(.+?)（\1）$/;
/** 文本中的内部码片段：至少 3 位的大写标识符，可带方括号参数 */
const CODE_TOKEN = /([A-Z][A-Z0-9_]{2,}(?:\[[^\]]*\])?)/g;

/** 把文本按内部码片段切开；没有内部码时返回单段 */
export function splitReasonSegments(text: string): ReasonTextSegment[] {
  const segments: ReasonTextSegment[] = [];
  let last = 0;
  for (const match of text.matchAll(CODE_TOKEN)) {
    const start = match.index ?? 0;
    if (start > last) {
      segments.push({ text: text.slice(last, start), isCode: false });
    }
    segments.push({ text: match[0], isCode: true });
    last = start + match[0].length;
  }
  if (last < text.length) {
    segments.push({ text: text.slice(last), isCode: false });
  }
  return segments;
}

/**
 * 复核原因码 → 可展示结构。空原因返回 null（调用方不渲染归因块）。
 * 后端新增、码表尚未覆盖的原因码不会被吞掉：以次要颜色原样显示。
 */
export function describeReviewReason(reason?: string | null): ReviewReasonDisplay | null {
  if (!reason || !reason.trim()) {
    return null;
  }
  const rawCode = reason.trim();
  const formatted = formatReviewReason(rawCode)
    .replace(TRAILING_CODE_GROUP, '')
    .replace(REDUNDANT_GROUP, '$1');
  return {
    bucketLabel: reviewBucketLabel(reviewBucketOf(rawCode)),
    segments: splitReasonSegments(formatted),
    rawCode,
  };
}
