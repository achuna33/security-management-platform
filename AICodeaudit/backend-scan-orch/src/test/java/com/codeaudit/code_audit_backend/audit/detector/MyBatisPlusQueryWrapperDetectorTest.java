package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T3：MyBatis-Plus QueryWrapper 动态拼接检测器——原型片段取自 JeecgBoot 真实漏洞
 * （SysAnnouncementSendController.editByAnntIdAndUserId 的 last() 拼接）与安全形式对照。
 */
class MyBatisPlusQueryWrapperDetectorTest {

    private final MyBatisPlusQueryWrapperDetector detector = new MyBatisPlusQueryWrapperDetector();

    /** JeecgBoot SysAnnouncementSendController 真实片段（CVE 原型：登录用户即可时间盲注）。 */
    private static final String JEECG_LAST_CONCAT = ""
            + "package org.jeecg.modules.system.controller;\n"
            + "import com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper;\n"
            + "public class SysAnnouncementSendController {\n"
            + "    @PutMapping(value = \"/editByAnntIdAndUserId\")\n"
            + "    public Result<SysAnnouncementSend> editById(@RequestBody JSONObject json) {\n"
            + "        String anntId = json.getString(\"anntId\");\n"
            + "        LambdaUpdateWrapper<SysAnnouncementSend> updateWrapper = new UpdateWrapper().lambda();\n"
            + "        updateWrapper.set(SysAnnouncementSend::getReadFlag, CommonConstant.HAS_READ_FLAG);\n"
            + "        updateWrapper.last(\"where annt_id ='\"+anntId+\"' and user_id ='\"+userId+\"'\");\n"
            + "        sysAnnouncementSendService.update(announcementSend, updateWrapper);\n"
            + "        return result;\n"
            + "    }\n"
            + "}\n";

    @Test
    void detectsJeecgStyleLastConcat() {
        List<VulnerabilityDTO> findings = detector.detect(JEECG_LAST_CONCAT, "java",
                "jeecg-module-system/jeecg-system-biz/src/main/java/org/jeecg/modules/system/controller/SysAnnouncementSendController.java");
        assertEquals(1, findings.size(), "last() 字符串拼接应命中一次");
        VulnerabilityDTO f = findings.get(0);
        assertEquals("SQL_INJECTION", f.getType());
        assertEquals("high", f.getSeverity());
        assertEquals("editById", f.getMethodName(), "应定位到所在方法");
        assertTrue(f.getDescription().contains("last"), "描述应指明 API");
    }

    @Test
    void detectsVariableOnlyLastAndApply() {
        String code = ""
                + "import com.baomidou.mybatisplus.core.conditions.query.QueryWrapper;\n"
                + "public class X {\n"
                + "    void m(String col, String cond) {\n"
                + "        wrapper.last(col);\n"
                + "        wrapper.apply(cond);\n"
                + "        wrapper.having(\"count(*) > \" + n);\n"
                + "    }\n"
                + "}\n";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "X.java");
        assertEquals(3, findings.size(), "变量直传 last/apply 与 having 拼接均应命中");
    }

    @Test
    void whitelistsConstantAndPlaceholderForms() {
        String code = ""
                + "import com.baomidou.mybatisplus.core.conditions.query.QueryWrapper;\n"
                + "public class Safe {\n"
                + "    void m(String userId) {\n"
                + "        wrapper.last(\"limit 1\");\n"
                + "        wrapper.orderByAsc(\"create_time\");\n"
                + "        wrapper.apply(\"user_id = {0}\", userId);\n"
                + "        wrapper.apply(\"date_format(create_time, '%Y') &gt; {0}\", year);\n"
                + "    }\n"
                + "}\n";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Safe.java");
        assertTrue(findings.isEmpty(), "纯常量与 {n} 占位符安全形式不应命中: " + findings);
    }

    @Test
    void ignoresNonWrapperContext() {
        String code = ""
                + "public class Plain {\n"
                + "    void m(String s) {\n"
                + "        foo.last(\"a\" + s);\n"
                + "    }\n"
                + "}\n";
        assertTrue(detector.detect(code, "java", "Plain.java").isEmpty(),
                "无 QueryWrapper 家族特征的文件跳过（控成本与误报）");
    }

    @Test
    void dynamicComponentAnalysis() {
        assertTrue(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("\"where id='\" + anntId + \"'\"", false));
        assertTrue(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("col", false), "纯变量直传");
        assertTrue(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("String.format(\"%s\", x)", false));
        assertFalse(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("\"limit 1\"", false), "纯字面量");
        assertFalse(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("\"create_time\"", false));
        assertFalse(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("\"user_id = {0}\", userId", true),
                "apply 占位符形式豁免");
        assertTrue(MyBatisPlusQueryWrapperDetector.hasDynamicComponent("\"user_id = \" + userId", true),
                "apply 拼接形式仍命中");
    }
}
