package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-D（TODO-216）：同控制器鉴权一致性检测器回归。
 * 纪律：静态开关默认 false（零漂移）；每用例后复位，防静态位泄漏到其他测试。
 */
class AuthzConsistencyDetectorTest {

    private final AuthzConsistencyDetector detector = new AuthzConsistencyDetector();

    @AfterEach
    void resetSwitch() {
        AuthzConsistencyDetector.setEnabled(false);
    }

    private static final String MIXED_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "@RequestMapping(\"/orders\")\n"
            + "public class OrderController {\n"
            + "  @GetMapping(\"/{id}\")\n"
            + "  @PreAuthorize(\"hasRole('USER')\")\n"
            + "  public String get(@org.springframework.web.bind.annotation.PathVariable Long id) {\n"
            + "    return service.get(id);\n"
            + "  }\n"
            + "  @DeleteMapping(\"/{id}\")\n"
            + "  public void delete(@org.springframework.web.bind.annotation.PathVariable Long id) {\n"
            + "    service.delete(id);\n"
            + "  }\n"
            + "  @PostMapping\n"
            + "  @PermitAll\n"
            + "  public String create(String body) {\n"
            + "    return body;\n"
            + "  }\n"
            + "}\n";

    private static final String PREFIX_SPLIT_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "public class CatalogController {\n"
            + "  @GetMapping(\"/catalog/items\")\n"
            + "  @PreAuthorize(\"hasRole('ADMIN')\")\n"
            + "  public String items() {\n"
            + "    return \"items\";\n"
            + "  }\n"
            + "  @GetMapping(\"/catalog/public\")\n"
            + "  public String pub() {\n"
            + "    return \"pub\";\n"
            + "  }\n"
            + "}\n";

    private static final String CLASS_LEVEL_GUARDED =
            "package demo;\n"
            + "@RestController\n"
            + "@PreAuthorize(\"hasRole('ADMIN')\")\n"
            + "public class AdminController {\n"
            + "  @GetMapping(\"/a\")\n"
            + "  public String a() { return \"a\"; }\n"
            + "  @DeleteMapping(\"/b\")\n"
            + "  public String b() { return \"b\"; }\n"
            + "}\n";

    @Test
    void 开关关_恒空结果_零漂移() {
        assertFalse(AuthzConsistencyDetector.isEnabled(), "默认必须关闭（零漂移基线）");
        List<VulnerabilityDTO> out = detector.detect(MIXED_CONTROLLER, "java", "OrderController.java");
        assertTrue(out.isEmpty(), "开关关时不得产出任何 finding");
    }

    @Test
    void 混合控制器_写面暴露与PermitAll并置_两模式命中() {
        AuthzConsistencyDetector.setEnabled(true);
        List<VulnerabilityDTO> out = detector.detect(MIXED_CONTROLLER, "java", "OrderController.java");

        assertEquals(2, out.size(), "P1(delete 无注解 vs get 有注解) + P3(create @PermitAll) 各一条，实际: " + out);
        VulnerabilityDTO writeExposure = findByMethod(out, "delete");
        assertEquals("AUTH_BYPASS", writeExposure.getType());
        assertEquals("high", writeExposure.getSeverity());
        assertEquals("java-authz-consistency", writeExposure.getSlink());
        assertTrue(writeExposure.getDescription().contains("write-unannotated-vs-read-annotated"),
                "描述须带模式标识，实际: " + writeExposure.getDescription());
        assertTrue(writeExposure.getDescription().contains("hasRole('USER')"),
                "描述须携带对照入口的注解证据");

        VulnerabilityDTO permitAll = findByMethod(out, "create");
        assertTrue(permitAll.getDescription().contains("permitall-mixed"),
                "P3 模式标识，实际: " + permitAll.getDescription());
        assertTrue(permitAll.getDescription().contains("@PermitAll"));
    }

    @Test
    void 同前缀口径分裂_模式二命中() {
        AuthzConsistencyDetector.setEnabled(true);
        List<VulnerabilityDTO> out = detector.detect(PREFIX_SPLIT_CONTROLLER, "java", "CatalogController.java");

        assertEquals(1, out.size());
        assertEquals("pub", out.get(0).getMethodName());
        assertTrue(out.get(0).getDescription().contains("prefix-inconsistent"));
        assertTrue(out.get(0).getDescription().contains("/catalog"));
    }

    @Test
    void 类级注解全覆盖_不产候选() {
        AuthzConsistencyDetector.setEnabled(true);
        List<VulnerabilityDTO> out = detector.detect(CLASS_LEVEL_GUARDED, "java", "AdminController.java");
        assertTrue(out.isEmpty(), "类级 @PreAuthorize 覆盖全部方法——全类统一防护不产候选");
    }

    @Test
    void 非控制器与单入口文件_跳过() {
        AuthzConsistencyDetector.setEnabled(true);
        assertTrue(detector.detect("public class Pojo { }", "java", "Pojo.java").isEmpty());

        String single = "package demo;\n"
                + "@RestController\n"
                + "public class OneController {\n"
                + "  @GetMapping(\"/only\")\n"
                + "  @PreAuthorize(\"hasRole('X')\")\n"
                + "  public String only() { return \"x\"; }\n"
                + "}\n";
        assertTrue(detector.detect(single, "java", "OneController.java").isEmpty(),
                "映射入口 < 2 无对照面，跳过");
    }

    private static VulnerabilityDTO findByMethod(List<VulnerabilityDTO> out, String method) {
        for (VulnerabilityDTO v : out) {
            if (method.equals(v.getMethodName())) {
                return v;
            }
        }
        throw new AssertionError("未找到方法 " + method + " 的 finding: " + out);
    }
}
