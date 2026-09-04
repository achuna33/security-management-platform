package com.codeaudit.code_audit_backend.audit.cpg.taint;

/**
 * Sanitizer 拦截策略（模块层收尾：CPGFlowService 策略剥离）。
 *
 * <p>语义边界：</p>
 * <ul>
 *   <li><b>拦截是流事实</b>：污点实参流入净化函数后，其返回值不再携带污点——
 *       传播扫描必须在此截断（不续链、不容器传播、不作 Sink 续链），这属于 CPG 流事实；</li>
 *   <li><b>SANITIZED 是判定</b>：把"被截断"升格为 SANITIZED verdict 是策略层行为，
 *       由 SinkMatcher（断跳判定）消费 {@code sanitizerIntercepted} 事件完成，不在传播层发生。</li>
 * </ul>
 *
 * <p>本类是传播层唯一的拦截决策点：名单来源（目录化的
 * {@link TaintSanitizerRegistry}，含 additional/excluded 覆盖）与"何时算净化调用"
 * 的口径在此统一，CPGFlowService 不再各自解释。</p>
 */
public final class SanitizerInterceptionPolicy {

    private SanitizerInterceptionPolicy() {
    }

    /**
     * 该调用键是否应按净化处理（截断污点传播）。
     *
     * @param registry 可为 null（mid-chain 全参回退跳 / 未配置 sanitizer 模式时不拦截）
     * @param callKey  方法调用键（类名.方法名 或解析后的调用标识），null/空白不拦截
     */
    public static boolean intercepts(TaintSanitizerRegistry registry, String callKey) {
        if (registry == null || callKey == null || callKey.trim().isEmpty()) {
            return false;
        }
        return registry.isSanitizerCall(callKey);
    }
}
