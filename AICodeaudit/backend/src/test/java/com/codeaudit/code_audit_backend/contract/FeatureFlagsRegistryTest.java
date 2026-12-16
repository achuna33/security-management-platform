package com.codeaudit.code_audit_backend.contract;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.ConfigurationProperties;

import com.codeaudit.code_audit_backend.alert.AlertProperties;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PhpWorkerProperties;
import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;

/**
 * 开关台账覆盖校验(微服务改造方案 §5.5):
 * <ul>
 *   <li>已知 @ConfigurationProperties 类的全部 <b>布尔字段</b>(灰度/降级/路由开关)
 *       必须在 contracts/feature-flags.md 登记;</li>
 *   <li>既有 @Value 形态的开关(无属性类)以显式清单登记,同样校验覆盖;</li>
 *   <li>新增开关字段未登记时本测试失败——先登记台账,再合代码。</li>
 * </ul>
 * 纯调参(int/long/String,如超时/TTL/endpoint)不强制登记,见台账文末边界说明。
 */
class FeatureFlagsRegistryTest {

    private static final Path FLAGS_DOC = Paths.get("..", "contracts", "feature-flags.md");

    /** 受治理的属性类(新增开关类时在此登记)。 */
    private static final Class<?>[] GOVERNED_PROPERTY_CLASSES = {
            EventBusProperties.class,
            JavaDeepWorkerProperties.class,
            GoDeepWorkerProperties.class,
            PhpWorkerProperties.class,
            NodeWorkerProperties.class,
            CsharpWorkerProperties.class,
            CppWorkerProperties.class,
            AlertProperties.class
    };

    /** 无属性类的既有 @Value 开关(skill-mode/补码/编排/codeql 执行形态)。 */
    private static final String[] LEGACY_VALUE_FLAGS = {
            "ai.audit.skill-mode",
            "ai.audit.skill-mode-gray-project-ids",
            "ai.audit.orchestrator",
            "ai.audit.native-inner-supplement",
            "ai.audit.agent-history-seed-enabled",
            "codeql.runner.mode"
    };

    @Test
    void everyBooleanSwitchShouldBeRegisteredInFeatureFlagsDoc() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(FLAGS_DOC), "contracts/feature-flags.md not available");
        String doc = new String(Files.readAllBytes(FLAGS_DOC), StandardCharsets.UTF_8);

        Set<String> requiredKeys = new TreeSet<String>();
        for (Class<?> clazz : GOVERNED_PROPERTY_CLASSES) {
            String prefix = clazz.getAnnotation(ConfigurationProperties.class).prefix();
            for (Field field : clazz.getDeclaredFields()) {
                if (field.getType() == boolean.class || field.getType() == Boolean.class) {
                    requiredKeys.add(prefix + "." + kebab(field.getName()));
                }
            }
        }
        // routing-percent 是 int 形态的灰度开关,布尔规则覆盖不到,显式补充
        requiredKeys.add("audit.eventbus.scan-routing-percent");
        for (String key : LEGACY_VALUE_FLAGS) {
            requiredKeys.add(key);
        }

        StringBuilder missing = new StringBuilder();
        for (String key : requiredKeys) {
            if (!doc.contains("`" + key + "`")) {
                missing.append("\n  - ").append(key);
            }
        }
        assertTrue(missing.length() == 0,
                "以下开关未在 contracts/feature-flags.md 登记(先登记再合码):" + missing);
    }

    @Test
    void flagsDocShouldDeclareGovernanceColumns() throws IOException {
        Assumptions.assumeTrue(Files.isRegularFile(FLAGS_DOC), "contracts/feature-flags.md not available");
        String doc = new String(Files.readAllBytes(FLAGS_DOC), StandardCharsets.UTF_8);
        for (String column : new String[] {"默认值", "灰度范围", "负责人", "退役条件", "最晚收敛"}) {
            assertTrue(doc.contains(column), "feature-flags.md 缺少治理列: " + column);
        }
    }

    private static String kebab(String camel) {
        return camel.replaceAll("([a-z0-9])([A-Z])", "$1-$2").toLowerCase();
    }
}
