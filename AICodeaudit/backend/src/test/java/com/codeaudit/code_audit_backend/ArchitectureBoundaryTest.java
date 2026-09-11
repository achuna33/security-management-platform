package com.codeaudit.code_audit_backend;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.library.freeze.FreezingArchRule;

/**
 * 依赖边界固化测试（微服务改造 M0，见总体设计方案 §7 M0 首项验收）。
 *
 * <p>策略：目标态规则 + freeze 模式——现存违反被冻结在
 * src/test/resources/archunit-store 基线里，新增违反立即失败；
 * 随 M1~M3 各域迁出，存量违反逐步清零后删除基线行。
 * 这是"Maven 多模块物理拆分"之前的逻辑边界护栏（物理拆分待当前
 * 开发分支合入 main 后启动，见方案 R8）。
 */
@AnalyzeClasses(packages = "com.codeaudit.code_audit_backend",
        importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureBoundaryTest {

    private static final String[] BUSINESS_DOMAINS = {
            "..audit..", "..scan..", "..analysis..", "..agent..", "..finding..", "..component..", "..vulnintel.."
    };

    @ArchTest
    static final ArchRule DTO_LAYER_PURITY = FreezingArchRule.freeze(
            noClasses().that().resideInAPackage("..dto..")
                    .should().dependOnClassesThat().resideInAnyPackage("..service..", "..repository..", "..controller..")
                    .because("dto 是服务间契约载体（M0 起逐步纳入 contracts/ 治理），不得反向依赖业务实现"));

    @ArchTest
    static final ArchRule EVENTBUS_IS_INFRASTRUCTURE = FreezingArchRule.freeze(
            noClasses().that().resideInAPackage("..eventbus..")
                    .should().dependOnClassesThat().resideInAnyPackage(BUSINESS_DOMAINS)
                    .because("eventbus 是跨域基建，不得耦合业务域（M1 起由各域实现 EventConsumerHandler）"));

    @ArchTest
    static final ArchRule UTILS_NOT_DEPEND_ON_PERSISTENCE = FreezingArchRule.freeze(
            noClasses().that().resideInAPackage("..utils..")
                    .should().dependOnClassesThat().resideInAnyPackage("..repository..", "..entity..")
                    .because("工具层不得访问持久化层（M1 拆分时 utils 随 common 下沉）"));

    @ArchTest
    static final ArchRule AI_DOMAIN_NOT_DEPEND_ON_SCAN_DOMAIN = FreezingArchRule.freeze(
            noClasses().that().resideInAPackage("..audit.ai..")
                    .should().dependOnClassesThat().resideInAPackage("..scan..")
                    .because("M2 拆分前置：AI 审计域不得直接依赖扫描编排域，跨域走事件/契约"));

    @ArchTest
    static final ArchRule FINDING_DOMAIN_NOT_DEPEND_ON_SCAN_DOMAIN = FreezingArchRule.freeze(
            noClasses().that().resideInAPackage("..finding..")
                    .should().dependOnClassesThat().resideInAPackage("..scan..")
                    .because("M3 拆分前置：漏洞台账域不得直接依赖扫描编排域，跨域走事件/契约"));

    /**
     * 补码内容库双链路纪律(docs/supplement-code-store-design.md §16):
     * 两条补码链路(外循环 Orchestrator / 内循环 SupplementMethodService)禁止绕过
     * SupplementSourceRouter 直调 CallChainCodeExtractor.loadFullMethodBlock——
     * 否则灰度开关切换时取码行为分叉,且对拍无法归因。
     */
    @ArchTest
    static final ArchRule SUPPLEMENT_CHAINS_MUST_FETCH_VIA_ROUTER =
            noClasses().that().haveSimpleName("SupplementMethodService")
                    .or().haveSimpleName("HitDefectAuditOrchestrator")
                    .should().callMethod(com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor.class,
                            "loadFullMethodBlock",
                            com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession.class, String.class)
                    .orShould().callMethod(com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor.class,
                            "loadFullMethodBlock", String.class, String.class)
                    .because("双补码链路的取码必须经 SupplementSourceRouter(内容库优先/归档兜底/观测计数统一收口)");
}
