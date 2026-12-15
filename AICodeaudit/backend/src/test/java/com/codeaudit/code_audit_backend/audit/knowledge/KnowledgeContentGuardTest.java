package com.codeaudit.code_audit_backend.audit.knowledge;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KnowledgeContentGuardTest {

    // ── 评价性用语（原有规则） ──────────────────────────────────

    @Test
    void descriptiveContentPasses() {
        assertFalse(KnowledgeContentGuard.containsEvaluativeLanguage(
                "鉴权发生在 AuthInterceptor（INTERCEPTOR 层），覆盖 /api/**，排除 /public/**"));
        assertFalse(KnowledgeContentGuard.containsEvaluativeLanguage(
                "订单金额由 orderPricingDao 于服务端查询"));
    }

    @Test
    void evaluativeContentRejected() {
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("该项目鉴权薄弱"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("此处疑似存在越权漏洞"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("鉴权体系完备"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("存在风险"));
        assertTrue(KnowledgeContentGuard.containsEvaluativeLanguage("建议增加属主校验"));
    }

    @Test
    void evidenceValidation() {
        assertTrue(KnowledgeContentGuard.hasValidEvidence(
                "[{\"file\":\"src/AuthInterceptor.java\",\"line\":57,\"quote\":\"addPathPatterns\"}]"));
        // 空数组 / 缺 file / 非法 JSON 均无效
        assertFalse(KnowledgeContentGuard.hasValidEvidence("[]"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(
                "[{\"line\":57}]"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence("not-json"));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(null));
        assertFalse(KnowledgeContentGuard.hasValidEvidence(""));
        assertEquals(Arrays.asList("a.java", "b.java"), KnowledgeContentGuard.evidenceFiles(
                "[{\"file\":\"a.java\",\"line\":1},{\"file\":\"b.java\"}]"));
    }

    // ── 模式 1：否定词 + 安全词 / 鉴权注解名 ───────────────────

    @Test
    void missingSecurityControlRejected() {
        assertTrue(!KnowledgeContentGuard.findMissingSecurityControl("方法 c 无 @RequiresRoles/@RequiresPermissions 注解").isEmpty());
        assertTrue(!KnowledgeContentGuard.findMissingSecurityControl("j.e() 仅做重名追加去重，均不含路径穿越校验逻辑").isEmpty());
        assertTrue(!KnowledgeContentGuard.findMissingSecurityControl("拦截器仅开启注解鉴权").isEmpty());
        assertTrue(!KnowledgeContentGuard.findMissingSecurityControl("util.i 的 i.a(String,String) 无规范化/白名单处理").isEmpty());
        // 存量库反例（id=132）：「项目无鉴权/授权层…接口为匿名可达」
        assertTrue(!KnowledgeContentGuard.findMissingSecurityControl("项目无鉴权/授权层，接口为匿名可达").isEmpty());
    }

    @Test
    void mechanismDescriptionsNotTreatedAsMissingControl() {
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("登录校验由 LoginTokenInterceptor.preHandle 实现").isEmpty());
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("身份经 TokenKit.verify 校验签名令牌，未登录抛 BizException").isEmpty());
        // 「未登录用户被拦截」：拦截是施加在主语上的动作，不是主语缺少的东西
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("未登录用户被 LoginTokenInterceptor 拦截").isEmpty());
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("未登录请求由拦截器重定向到登录页").isEmpty());
        // 「否定词 + 任意注解名」不进模式 1：@RoleGate 不在鉴权注解名表里
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("方法与类均无 @RoleGate 时走兜底分支").isEmpty());
        // 小句边界：「未过期，每步校验」分属两个小句
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("结束时间未过期，每步校验 id 存在").isEmpty());
    }

    @Test
    void doubleNegativeSayingTheControlStillAppliesIsNotAMissingControl() {
        // 存量库 id=59（回扫预演发现的误杀）：「未被排除出登录拦截」说的是仍受拦截保护
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("/api/** 未被排除出登录拦截，匿名请求在该处抛 NOT_LOGIN").isEmpty());
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("管理接口未豁免鉴权").isEmpty());
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("导出接口未被绕过校验").isEmpty());
        assertTrue(KnowledgeContentGuard.findMissingSecurityControl("内部接口未跳过授权检查").isEmpty());
        assertFalse(KnowledgeContentGuard.evaluate("登录拦截器位置与匿名请求处理",
                "登录态核验由 LoginTokenInterceptor 实现，位于第 50-53 行；/api/** 未被排除出登录拦截，匿名请求在该处抛 NOT_LOGIN。")
                .isRejected());
        // 否定的是控制本身时照旧拒收
        assertEquals(1, KnowledgeContentGuard.findMissingSecurityControl("管理接口未鉴权").size());
        assertEquals(1, KnowledgeContentGuard.findMissingSecurityControl("导出接口未经校验").size());
        assertEquals(1, KnowledgeContentGuard.findMissingSecurityControl("close 方法无 @PreAuthorize 注解").size());
    }

    // ── 模式 2：流向叙事 + 同句 IO API ─────────────────────────

    @Test
    void flowNarrativeWithIoApiRejected() {
        assertTrue(!KnowledgeContentGuard.findFlowNarrative("i.b 将参数直接字符串拼接进 FileInputStream").isEmpty());
        assertTrue(!KnowledgeContentGuard.findFlowNarrative("mapSource.getName() 未经校验即传入 new FileInputStream(name)").isEmpty());
        assertTrue(!KnowledgeContentGuard.findFlowNarrative("导出目录原样流入 Paths.get(dir)").isEmpty());
        // 不带副词的同一类叙事（真机验收：上一轮带「直接」被拦，这一轮去掉副词就入库了）
        assertTrue(KnowledgeContentGuard.findFlowNarrative("name 以字符串拼接进入 FileInputStream").size() == 1);
        assertTrue(KnowledgeContentGuard.findFlowNarrative(
                "util.i 的 b 方法（第 74 行）以字符串拼接构造 FileInputStream。").size() == 1);
    }

    @Test
    void flowNarrativeWithoutTriggerOrIoApiPasses() {
        // 「拼接」后面跟的不是 IO API（落盘的是项目自己的工具类），同句也没有别的 IO API
        assertTrue(KnowledgeContentGuard.findFlowNarrative("按 filename=fileName+suffix 拼接文件名并调用 common.util.j 落盘").isEmpty());
        // IO API 在下一个小句里：隔着小句边界不算「拼接进去」
        assertTrue(KnowledgeContentGuard.findFlowNarrative(
                "压缩产物文件名为该批次号拼接 \".zip\"，zip 容器写入通过 Files.newOutputStream(Paths.get(zipFileName)) 完成").isEmpty());
        // 没有「拼接」这类动词（规则 5 压低比例，守门拦不住的那一类）
        assertTrue(KnowledgeContentGuard.findFlowNarrative(
                "放入导出 JSONArray（data.put(\"fileName\", ...)）并传入 exportMore；同一 VO 的 domain 字段由服务端覆盖").isEmpty());
        // 有触发词但同句没有 IO API
        assertTrue(KnowledgeContentGuard.findFlowNarrative("zipFilePath 由 downloadPath 直接拼接 batchNo").isEmpty());
    }

    // ── 模式 3：全局缺失 ───────────────────────────────────────

    @Test
    void globalAbsenceRejected() {
        assertTrue(KnowledgeContentGuard.evaluate("鉴权实现位置",
                "鉴权实现位于 MVC 拦截器层，无 Spring Security 过滤器链").isRejected());
        assertTrue(KnowledgeContentGuard.evaluate("项目制品内无解压逻辑",
                "项目内不存在解压代码；ZIP 相关实现为创建/打包方向").isRejected());
        assertTrue(KnowledgeContentGuard.evaluate("过滤器", "未配置 Filter/Servlet 层安全过滤器链").isRejected());
    }

    @Test
    void packageScopeDescriptionsPass() {
        assertFalse(KnowledgeContentGuard.evaluate("制品范围",
                "制品源码不含 org.jeecg.modules.jmreport.automate 包；automate 相关接口属 jmreport 依赖 JAR").isRejected());
        assertFalse(KnowledgeContentGuard.evaluate("构建",
                "项目没有使用 Lombok，getter 均为手写代码").isRejected());
        assertFalse(KnowledgeContentGuard.evaluate("打包",
                "导出打包流程全程为 ZIP 压缩（创建压缩包），写 .zip 容器文件").isRejected());
    }

    // ── 模式 4：入口级缺失注解断言（锚主语） ───────────────────

    @Test
    void entryLevelAnnotationAbsenceRejected() {
        assertTrue(!KnowledgeContentGuard.findEntryAnnotationAbsence("/api/admin/delete 方法未标 @RoleGate").isEmpty());
        assertTrue(!KnowledgeContentGuard.findEntryAnnotationAbsence("OrderController#remove 未声明 @PreAuthorize").isEmpty());
        assertTrue(!KnowledgeContentGuard.findEntryAnnotationAbsence("入口 /export/job/run/{jobId} 未标注 @JimuNoLoginRequired").isEmpty());
        assertTrue(!KnowledgeContentGuard.findEntryAnnotationAbsence(
                "POST /jmreport/map/queryMapByCode 以 @RequestBody 接收，方法 c 无 @RoleGate").isEmpty());
    }

    @Test
    void mechanismAndDeclarativeSentencesPass() {
        // 机制条件句：讲的是无注解时怎么走，不是缺失
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence(
                "方法与类均无 @RoleGate 时走兜底分支：后台区域入口执行 enforceConsoleArea").isEmpty());
        // 没有注解记号，只有「注解」二字
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence(
                "RoleGateInterceptor 无注解兜底读取 SecurityConfig.getAreaPatterns() 后做路径匹配").isEmpty());
        // 机制定语从句
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence("未标注 @RoleGate 的入口由 enforceConsoleArea 处理").isEmpty());
        // 声明性描述
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence(
                "相关入口以 @RequiresRoles/@RequiresPermissions 注解声明所需角色与权限码").isEmpty());
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence(
                "@RoleGate 校验基于 CurrentUser.role 与注解声明角色集合的比较").isEmpty());
        // 非安全含义的注解
        assertTrue(KnowledgeContentGuard.findEntryAnnotationAbsence(
                "/export/job/run/{jobId} 方法签名仅含 @PathVariable jobId，无 MultipartFile 参数").isEmpty());
    }

    @Test
    void evaluateCollectsReasonsFromTitleAndContent() {
        KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate(
                "订单删除入口未标 @RoleGate",
                "鉴权实现位于 MVC 拦截器层，无 Spring Security 过滤器链；该方法疑似存在风险");
        assertTrue(verdict.isRejected());
        List<String> reasons = verdict.getReasons();
        assertTrue(reasons.stream().anyMatch(reason -> reason.startsWith("入口缺失断言")));
        assertTrue(reasons.stream().anyMatch(reason -> reason.startsWith("全局缺失")));
        assertTrue(reasons.stream().anyMatch(reason -> reason.startsWith("评价性用语")));
        assertTrue(verdict.summary().contains("；"));
        // 否定式的机制描述不应被误杀
        assertFalse(KnowledgeContentGuard.evaluate("RoleGateInterceptor 的注解校验与无注解兜底两条路径",
                "方法与类均无 @RoleGate 时走兜底分支；无注解兜底读取 SecurityConfig.getAreaPatterns()").isRejected());
    }

    @Test
    void transcribedVerdictsRejected() {
        // 真机验收时在存量行里见到的写法：台账结论枚举、decision 字段、巡检结论、裁定 / 论证有效
        for (String content : Arrays.asList(
                "同一入口 AdminOrderController#close 另有台账记录 #160871，AUTH_BYPASS 类目 decision=ANY_PATH_VULNERABLE（pathCount=1）",
                "三条判定记录均为 ALL_PATHS_NOT_VULNERABLE、status=success",
                "/api/console/promo/coupon/reissue 的巡检结论为 rejected：登录拦截器先解析服务端派生身份",
                "该入口的鉴权/属主控制已被入口巡检裁定有效",
                "reissue 入口控制面经巡检论证为在位",
                "CSRF 校验位于拦截器层；巡检论证该控制成立",
                "该入口质疑判定为 rejected，即该资源级授权检查经论证成立",
                "入口巡检记录：/api/tools/ping | 类目 AUTH_BYPASS | verdict=confirmed")) {
            KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate("标题不含判定", content);
            assertTrue(verdict.isRejected(), "应拒收：" + content);
            assertTrue(verdict.getReasons().stream().anyMatch(reason -> reason.startsWith("转述判定")),
                    "应记为转述判定：" + verdict.summary() + " | " + content);
        }
    }

    @Test
    void verdictRuleLeavesCodeDescriptionsAlone() {
        // 「判定」作动词描述代码逻辑；「审计论证确认」引出的是控制链的位置——都不是对入口的裁决
        for (String content : Arrays.asList(
                "办公网来源判定：IntranetGuard.fromOffice（IntranetGuard.java:L24-28）优先读取请求头 X-Client-Addr，"
                        + "做 startsWith 前缀匹配（10. 开头内网段）判定办公网来源",
                "AuthBypassController#adminAccess 的 admin 判定在方法内基于客户端 role 参数完成"
                        + "（判定逻辑位于 AuthBypassController.java:49-50）",
                "令牌有效期为 30 分钟，校验是否有效由 TokenKit.verify 决定",
                "多条 AUTH_BYPASS 审计论证确认：router.all 全局 checkPrivileges 与路由级 authenticate "
                        + "组成的控制链位于路由挂载层并先于业务路由执行")) {
            KnowledgeContentGuard.Verdict verdict = KnowledgeContentGuard.evaluate("位置与来源", content);
            assertFalse(verdict.isRejected(), "不应误杀：" + verdict.summary() + " | " + content);
        }
    }
}
