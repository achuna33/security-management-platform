/**
 * review_reason 码表解析（TODO-113 遗留③）。
 *
 * 后端 forcedReviewReason v2 产出 `主码[;后缀归因]` 形态（如
 * `MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[validateFile]`），此前前端整串
 * 裸显内部码，人工复核台账无法直接读。此处映射为中文解释并保留原始码便于排查。
 *
 * TODO-198 码表单一化：本表是全前端唯一 reason 码表（aiAuditContent.ts re-export），
 * 覆盖后端全部 reason 字面量并集 + 旧口径短码（extractReviewReasonCode 无码时合成的
 * MODEL_UNCERTAIN、历史落库的 EVIDENCE_GAP 等）。后端新增桶码须同步本表。
 */

export const REVIEW_REASON_LABELS: Record<string, string> = {
  // 旧口径短码（历史落库值/无码合成）：
  SUPPLEMENT_UNRESOLVED: '送码未解析',
  SUPPLEMENT_EXHAUSTED: '补码用尽',
  EVIDENCE_GAP: '证据缺口',
  MODEL_UNCERTAIN: '模型未决',
  // forcedReviewReason v2 码表：
  MODEL_UNCERTAIN_NOT_TERMINAL: '模型未给出终局结论',
  CONCLUSION_UNPARSEABLE: '模型结论无法解析',
  EVIDENCE_INCOMPLETE: '证据不完整',
  CONTEXT_TRUNCATED: '上下文被截断',
  FINDING_EVIDENCE_MISSING: '漏洞证据缺失',
  PLAN_MANDATORY_INCOMPLETE: '必检计划未完成',
  RELATED_METHOD_UNRESOLVED: '关联方法体缺失',
  REQUIRED_PROJECT_CODE_MISSING: '项目源码缺失',
  PATH_AUDIT_FAILED: '路径审计失败（基础设施故障，重审可解）',
  PATH_AUDIT_SKIPPED: '路径审计被跳过（非豁免，重审可解）',
  EXEMPT_CODE_ZONE: '代码豁免区（第三方/依赖代码，不适用 AI 审计）',
  // 2026-12 暂停续跑：批次 token 预算熔断——未审计即挂起/转人工，续跑（重审）可解
  AI_BUDGET_EXCEEDED: '批次 token 预算熔断（未审计，可续跑）',
  BUDGET_EXCEEDED: '批次 token 预算熔断（未审计，可续跑）',
  // PoC 一致性守门（批次 #156 路径 7937 整改）：确认终局缺利用步骤 → 降级复核
  CONFIRMED_WITHOUT_POC: '确认漏洞缺少可复现利用步骤（PoC），已降级复核',
  POC_MISSING: '确认漏洞缺少可复现利用步骤（PoC），已降级复核',
  // PoC-入口路由一致性守门（AVUL-SAST-00022004 整改）：报文打不存在接口 → 降级复核
  CONFIRMED_WITH_POC_ROUTE_MISMATCH: 'PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核',
  POC_ROUTE_MISMATCH: 'PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核',
  // PoC-入口参数一致性守门（参数级校准）：参数名与入口形参完全不相交 → 降级复核
  CONFIRMED_WITH_POC_PARAM_MISMATCH: 'PoC 参数名与入口形参不一致（无法绑定生效），已降级复核',
  POC_PARAM_MISMATCH: 'PoC 参数名与入口形参不一致（无法绑定生效），已降级复核',
  // TODO-250 链闭环门（Tier A/C 预算护栏与复验失败；来源 ai_audit_logs 事件码，附码表防裸显）
  CHAIN_CLOSURE_FRAME_BUDGET: '链证据补齐受限（帧注入预算）',
  CHAIN_CLOSURE_ROUND_BUDGET: '链证据补齐受限（补码轮预算）',
  GLOBAL_EVIDENCE_VERIFY_FAILED: '全局证据服务端复验未通过（未继承）',
};

const SUPPLEMENT_UNRESOLVED_PREFIX = 'SUPPLEMENT_UNRESOLVED[';
const INFRA_CODE_PREFIX = 'PATH_AUDIT_';

export function formatReviewReason(reason?: string | null): string {
  if (!reason || !reason.trim()) {
    return '';
  }
  const parts = reason.trim().split(';');
  const code = parts[0].trim();
  // G1（2026-11-04）：PATH_AUDIT_FAILED[STREAM_ERROR] 形态——主码取前缀、错误码入详情
  const infraBracket = code.indexOf('[');
  if (code.startsWith(INFRA_CODE_PREFIX)) {
    const mainCode = infraBracket > 0 ? code.slice(0, infraBracket) : code;
    const errorCode = infraBracket > 0 && code.endsWith(']')
      ? code.slice(infraBracket + 1, code.length - 1)
      : '';
    const main = REVIEW_REASON_LABELS[mainCode] ?? mainCode;
    return errorCode ? `${main}（${mainCode}[${errorCode}]）` : `${main}（${mainCode}）`;
  }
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
 * uncertain=模型未决；parse=结论无法解析；infra=审计基础设施故障（G1，重审可解）。
 */
export type ReviewBucket = 'supply' | 'evidence' | 'uncertain' | 'parse' | 'infra';

const REVIEW_BUCKET_LABELS: Record<ReviewBucket, string> = {
  supply: '送码缺口',
  evidence: '证据缺失',
  uncertain: '模型未决',
  parse: '无法解析',
  infra: '审计失败',
};

export function reviewBucketOf(reason?: string | null): ReviewBucket {
  if (!reason || !reason.trim()) {
    return 'uncertain';
  }
  // 2026-12 暂停续跑：预算熔断优先归 infra 桶（存量行 review_reason 原文携带
  // AI_BUDGET_EXCEEDED，桶码懒修正前的兜底口径——与后端 resolveReviewReasonCode 同步）
  if (reason.includes('AI_BUDGET_EXCEEDED') || reason.includes('BUDGET_EXCEEDED')) {
    return 'infra';
  }
  if (reason.includes('EXEMPT_CODE_ZONE')) {
    return 'evidence'; // 豁免态只出现在非复核行（结论已是「不适用」），此处仅为码表兜底
  }
  if (reason.includes('CONFIRMED_WITHOUT_POC') || reason.includes('POC_MISSING')) {
    return 'evidence'; // 确认凭据（可复现利用步骤）缺失——静态边界，人工裁决
  }
  if (reason.includes('CONFIRMED_WITH_POC_ROUTE_MISMATCH') || reason.includes('POC_ROUTE_MISMATCH')) {
    return 'evidence'; // 确认凭据无效（报文打不存在接口）——人工裁决
  }
  if (reason.includes('CONFIRMED_WITH_POC_PARAM_MISMATCH') || reason.includes('POC_PARAM_MISMATCH')) {
    return 'evidence'; // 确认凭据无效（参数无法绑定生效）——人工裁决
  }
  if (reason.includes('PATH_AUDIT_FAILED') || reason.includes('PATH_AUDIT_SKIPPED')) {
    return 'infra';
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
