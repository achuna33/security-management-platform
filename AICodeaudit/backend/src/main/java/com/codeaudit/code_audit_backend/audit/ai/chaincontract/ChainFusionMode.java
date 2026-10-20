package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

/**
 * 链融合模式（TODO-153/PR-D，DC5）。
 * <ul>
 *   <li>OFF：完全关闭（kill switch），行为等价链契约合入前；</li>
 *   <li>SHADOW：只观测不注入——枚举+对拍照常执行并记 CHAIN_FUSION_SHADOW_OBSERVED，
 *       不注入链段、不 repair、不落 verdict，结论零影响（产出运行数据验证不变量）；</li>
 *   <li>ENFORCE：正式生效（注入/校验/repair/verdict 落库，沿用现有 CHAIN_CONTRACT_* 事件）。</li>
 * </ul>
 * 兼容映射：{@code ai.audit.chain-fusion-mode} 未配置（空）时按旧开关推导——
 * {@code chain-contract-enabled=true} → ENFORCE，否则 OFF。
 */
public enum ChainFusionMode {
    OFF,
    SHADOW,
    ENFORCE
}
