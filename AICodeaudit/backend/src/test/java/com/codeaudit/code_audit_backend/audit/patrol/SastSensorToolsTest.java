package com.codeaudit.code_audit_backend.audit.patrol;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A5/TODO-163 方向二锁定：SAST 只读传感器——
 * 单元域白名单（越界 SCOPE_DENIED）/ 路径后缀匹配 / 清单输出与 ruleKey 过滤 /
 * get_finding 详情与跨项目隔离。全部只读（无写路径可断言——工具实现即无写调用）。
 */
class SastSensorToolsTest {

    private static Vulnerability finding(Long id, Long projectId, String file, String line,
            String type, String proofStatus, Double confidence) {
        Vulnerability v = new Vulnerability();
        v.setId(id);
        Project project = new Project();
        project.setId(projectId);
        v.setProject(project);
        v.setFile(file);
        v.setLine(line);
        v.setType(type);
        v.setSeverity("HIGH");
        v.setProofStatus(proofStatus);
        v.setConfidenceScore(confidence);
        v.setDescription("desc-" + id);
        return v;
    }

    private static Map<String, Object> args(Object... kv) {
        Map<String, Object> map = new HashMap<String, Object>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            map.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return map;
    }

    @Test
    void runSastRulesListsScopedFindingsAndFiltersByRuleKey() {
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        when(repo.findByProjectId(7L)).thenReturn(Arrays.asList(
                finding(1L, 7L, "src/main/java/app/OrderController.java", "40",
                        "SQL_INJECTION", "CANDIDATE", 0.45D),
                finding(2L, 7L, "src/main/java/app/OrderController.java", "80",
                        "XSS", "PROVEN", 1.0D),
                finding(3L, 7L, "src/main/java/app/OtherController.java", "10",
                        "SQL_INJECTION", "CANDIDATE", 0.45D)));
        AgentToolbox.Tool tool = SastSensorTools.runSastRules(repo, 7L,
                new HashSet<String>(Collections.singletonList("src/main/java/app/OrderController.java")), SastSensorTools.newBudget());

        String out = tool.execute(args());
        assertTrue(out.contains("#1") && out.contains("#2"), "域内两条应列出: " + out);
        assertFalse(out.contains("#3"), "域外文件不得出现");
        assertTrue(out.contains("total=2"), out);

        String filtered = tool.execute(args("ruleKey", "sql"));
        assertTrue(filtered.contains("#1") && !filtered.contains("#2"), "ruleKey 过滤生效: " + filtered);
    }

    @Test
    void runSastRulesDeniesOutOfUnitScope() {
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        AgentToolbox.Tool tool = SastSensorTools.runSastRules(repo, 7L,
                new HashSet<String>(Collections.singletonList("src/main/java/app/OrderController.java")), SastSensorTools.newBudget());
        String denied = tool.execute(args("scope",
                Arrays.asList("src/main/java/app/OrderController.java", "etc/passwd")));
        assertTrue(denied.startsWith("SCOPE_DENIED"), "跨单元 scope 必须拒绝留痕: " + denied);

        String inScope = tool.execute(args("scope",
                Collections.singletonList("src/main/java/app/OrderController.java")));
        assertFalse(inScope.startsWith("SCOPE_DENIED"), "域内 scope 放行: " + inScope);
    }

    @Test
    void runSastRulesEmptyResultIsHonest() {
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        when(repo.findByProjectId(7L)).thenReturn(Collections.<Vulnerability>emptyList());
        AgentToolbox.Tool tool = SastSensorTools.runSastRules(repo, 7L,
                new HashSet<String>(Collections.singletonList("a.java")), SastSensorTools.newBudget());
        String out = tool.execute(args());
        assertTrue(out.contains("无既有命中记录"), "空结果如实声明（SAST 缺席对照）: " + out);
    }

    @Test
    void getFindingReturnsDetailAndEnforcesProjectAndScope() {
        Vulnerability inScope = finding(11L, 7L, "src/main/java/app/OrderController.java",
                "40", "SQL_INJECTION", "CANDIDATE", 0.45D);
        Vulnerability crossProject = finding(12L, 99L, "src/main/java/app/OrderController.java",
                "5", "XSS", "PROVEN", 1.0D);
        Vulnerability crossUnit = finding(13L, 7L, "src/main/java/app/Other.java",
                "9", "XSS", "PROVEN", 1.0D);
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        when(repo.findById(11L)).thenReturn(Optional.of(inScope));
        when(repo.findById(12L)).thenReturn(Optional.of(crossProject));
        when(repo.findById(13L)).thenReturn(Optional.of(crossUnit));
        when(repo.findById(999L)).thenReturn(Optional.<Vulnerability>empty());
        AgentToolbox.Tool tool = SastSensorTools.getFinding(repo, 7L,
                new HashSet<String>(Collections.singletonList("src/main/java/app/OrderController.java")), SastSensorTools.newBudget());

        String detail = tool.execute(args("id", 11L));
        assertTrue(detail.contains("id=11") && detail.contains("SQL_INJECTION")
                && detail.contains("判定=CANDIDATE"), "详情完整: " + detail);

        assertTrue(tool.execute(args("id", 12L)).contains("不存在"),
                "跨项目 id 不可读（隔离）");
        assertTrue(tool.execute(args("id", 13L)).startsWith("SCOPE_DENIED"),
                "跨单元文件域的 finding 拒绝留痕");
        assertTrue(tool.execute(args("id", 999L)).contains("不存在"), "不存在 id 如实返回");
        assertTrue(tool.execute(args("id", "abc")).contains("参数错误"), "非数字 id 参数错误");
    }

    @Test
    void pathMatchingToleratesPrefixAndSimpleNameForms() {
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        when(repo.findByProjectId(7L)).thenReturn(Collections.singletonList(
                finding(1L, 7L, "module-a/src/main/java/app/OrderController.java", "1",
                        "XSS", "PROVEN", 1.0D)));
        AgentToolbox.Tool tool = SastSensorTools.runSastRules(repo, 7L,
                new HashSet<String>(Collections.singletonList("src/main/java/app/OrderController.java")), SastSensorTools.newBudget());
        String out = tool.execute(args());
        assertTrue(out.contains("#1"), "制品相对路径 vs 带模块前缀路径应匹配（后缀规则）: " + out);
    }

    @Test
    void sensorBudgetCapsCallsAndCachesRepeatedArgs() {
        VulnerabilityRepository repo = mock(VulnerabilityRepository.class);
        when(repo.findByProjectId(7L)).thenReturn(Collections.singletonList(
                finding(1L, 7L, "src/main/java/app/OrderController.java", "40",
                        "SQL_INJECTION", "CANDIDATE", 0.45D)));
        when(repo.findById(1L)).thenReturn(Optional.of(
                finding(1L, 7L, "src/main/java/app/OrderController.java", "40",
                        "SQL_INJECTION", "CANDIDATE", 0.45D)));
        SastSensorTools.SensorBudget budget = new SastSensorTools.SensorBudget(2);
        java.util.Set<String> scope = new HashSet<>(
                Collections.singletonList("src/main/java/app/OrderController.java"));
        AgentToolbox.Tool list = SastSensorTools.runSastRules(repo, 7L, scope, budget);
        AgentToolbox.Tool detail = SastSensorTools.getFinding(repo, 7L, scope, budget);

        String first = list.execute(args());
        assertTrue(first.contains("#1"));
        // 同参缓存：命中不计次、标注 cached
        String cached = list.execute(args());
        assertTrue(cached.contains("#1") && cached.contains("(cached"), "缓存命中复用: " + cached);
        assertEquals(1, budget.usedCalls(), "缓存命中不消耗次数");
        // 详情同参两次 → 只计一次
        detail.execute(args("id", 1L));
        String cachedDetail = detail.execute(args("id", 1L));
        assertTrue(cachedDetail.contains("(cached"));
        assertEquals(2, budget.usedCalls());
        // 超上限：诚实拒绝并指引，不再查库
        String exhausted = list.execute(args("ruleKey", "xss"));
        assertTrue(exhausted.startsWith("SENSOR_BUDGET_EXHAUSTED"), "超限拒绝: " + exhausted);
        assertTrue(exhausted.contains("不要重试"));
        assertEquals(2, budget.usedCalls(), "拒绝路径不计数");
        // 不同参数本应消耗新一次——但已到上限，全部拒绝（预算单元级共享）
        assertTrue(detail.execute(args("id", 999L)).startsWith("SENSOR_BUDGET_EXHAUSTED"));
    }
}
