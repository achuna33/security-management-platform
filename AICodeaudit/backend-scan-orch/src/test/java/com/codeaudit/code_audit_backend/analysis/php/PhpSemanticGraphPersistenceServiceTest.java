package com.codeaudit.code_audit_backend.analysis.php;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M-G1 语义分层图构建测试（TODO-037）：buildRows 纯函数——
 * PhpClass/PhpFile/PhpRoute 节点 + CONTAINS/DECLARED_IN/EXTENDS/IMPLEMENTS/USES_TRAIT/ROUTES_TO 边。
 */
class PhpSemanticGraphPersistenceServiceTest {

    private static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    private static List<Map<String, Object>> symbols() {
        return Arrays.asList(
                map("kind", "class", "name", "PaymentGateway", "fqcn", "App\\Contracts\\PaymentGateway",
                        "file", "app/Contracts/PaymentGateway.php", "isInterface", true),
                map("kind", "class", "name", "StripeGateway", "fqcn", "App\\Services\\StripeGateway",
                        "file", "app/Services/StripeGateway.php",
                        "interfaces", Collections.singletonList("App\\Contracts\\PaymentGateway")),
                map("kind", "class", "name", "PayController", "fqcn", "App\\Http\\Controllers\\PayController",
                        "file", "app/Http/Controllers/PayController.php",
                        "parent", "App\\Http\\Controllers\\Controller",
                        "traits", Collections.singletonList("App\\Traits\\AuditTrait")),
                map("kind", "method", "name", "pay", "fqcn", "App\\Http\\Controllers\\PayController::pay",
                        "className", "App\\Http\\Controllers\\PayController",
                        "file", "app/Http/Controllers/PayController.php",
                        "logicalId", "php:app/Http/Controllers/PayController.php#PayController::pay"));
    }

    @Test
    void buildsClassNodesAndHierarchyEdges() {
        PhpSemanticGraphPersistenceService.SemanticRows rows = PhpSemanticGraphPersistenceService.buildRows(
                58L, symbols(), Collections.<Map<String, Object>>emptyList(),
                Collections.<Map<String, Object>>singletonList(map("logicalId", "php:app/Http/Controllers/PayController.php#PayController::pay", "className", "App\\Http\\Controllers\\PayController")));
        assertEquals(3, rows.classes.size(), "三个 class 符号入图");
        // 接口节点 isInterface 标记
        Map<String, Object> iface = rows.classes.get(0);
        assertEquals(Boolean.TRUE, iface.get("isInterface"));
        assertEquals("php-class:58:app\\contracts\\paymentgateway", iface.get("id"));
        // IMPLEMENTS：Stripe → PaymentGateway
        assertEquals(1, rows.implementsRows.size());
        assertEquals("php-class:58:app\\services\\stripegateway", rows.implementsRows.get(0).get("classId"));
        assertEquals("php-class:58:app\\contracts\\paymentgateway", rows.implementsRows.get(0).get("interfaceId"));
        // EXTENDS：PayController → Controller（父类不在项目符号内 → 静默跳过）
        assertEquals(0, rows.extendsRows.size(), "vendor 父类不入项目符号，跳边");
        // USES_TRAIT：trait 不在项目内 → 跳过
        assertEquals(0, rows.usesTraitRows.size());
        // DECLARED_IN：pay 方法 → PayController
        assertEquals(1, rows.declaredInRows.size());
        // CONTAINS：file → pay 方法
        assertEquals(1, rows.containsRows.size());
        assertTrue(String.valueOf(rows.containsRows.get(0).get("fileId"))
                .endsWith("app/Http/Controllers/PayController.php"));
    }

    @Test
    void buildsRouteNodesAndRoutesToMethods() {
        List<Map<String, Object>> routes = Collections.singletonList(
                map("framework", "LARAVEL", "httpMethod", "GET", "uri", "/pay",
                        "action", "PayController@pay", "file", "routes/web.php", "line", 12));
        PhpSemanticGraphPersistenceService.SemanticRows rows = PhpSemanticGraphPersistenceService.buildRows(
                58L, symbols(), routes,
                Collections.<Map<String, Object>>singletonList(map("logicalId", "php:app/Http/Controllers/PayController.php#PayController::pay", "className", "App\\Http\\Controllers\\PayController")));
        assertEquals(1, rows.routes.size());
        assertEquals("/pay", rows.routes.get(0).get("uri"));
        assertEquals(1, rows.routesToRows.size(), "action 解析到 pay 方法");
        assertTrue(String.valueOf(rows.routesToRows.get(0).get("methodId")).contains("#PayController::pay"));
    }

    @Test
    void logicalIdParsingHelpers() {
        assertEquals("src/A.php", PhpSemanticGraphPersistenceService.relativePathOf("php:src/A.php#run"));
        assertEquals("Runner", PhpSemanticGraphPersistenceService.classNameOf("php:x.php#Runner::go"));
        assertEquals("go", PhpSemanticGraphPersistenceService.plainNameOf("php:x.php#Runner::go"));
        assertNull(PhpSemanticGraphPersistenceService.classNameOf("php:x.php#run"));
        assertNull(PhpSemanticGraphPersistenceService.relativePathOf("not-php"));
    }

    @Test
    void resolveActionMethodPrefersClassSuffixMatch() {
        Map<String, List<String>> byName = new LinkedHashMap<String, List<String>>();
        byName.put("pay", new ArrayList<String>(Arrays.asList(
                "php:app/Other.php#pay", "php:app/Http/Controllers/PayController.php#PayController::pay")));
        Map<String, String> classNames = new LinkedHashMap<String, String>();
        classNames.put("php:app/Other.php#pay", "App\\Other");
        classNames.put("php:app/Http/Controllers/PayController.php#PayController::pay", "App\\Http\\Controllers\\PayController");
        // FQCN action（真实形态）
        String resolved = PhpSemanticGraphPersistenceService.resolveActionMethod(
                "App\\Http\\Controllers\\PayController@pay", byName, classNames);
        assertNotNull(resolved);
        assertTrue(resolved.contains("Http/Controllers"));
        // 短名 action 亦命中（尾段等名）
        String shortForm = PhpSemanticGraphPersistenceService.resolveActionMethod("PayController@pay", byName, classNames);
        assertNotNull(shortForm);
    }
}
