package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SINK 调用点合成的回归（AVUL-SAST-00015541 案例）：
 * 共享逻辑 sink（org.slf4j.Logger.error）无自有文件/行号时，漏洞主位置应合成到
 * 「调用方（倒数第二跳）文件 + CALLS 边行号」，而不是回退链首 SOURCE。
 */
class DefaultEngineFindingFactoryCallSiteTest {

    private static Map<String, Object> methodNode(String className, String name, String logicalId,
                                                  Integer callSiteLine) {
        Map<String, Object> properties = new HashMap<>();
        properties.put("name", name);
        properties.put("className", className);
        properties.put("logicalId", logicalId);
        if (callSiteLine != null) {
            properties.put("callSiteLine", callSiteLine);
        }
        Map<String, Object> node = new HashMap<>();
        node.put("id", "68\u001f" + logicalId);
        node.put("name", name);
        node.put("properties", properties);
        return node;
    }

    private static Map<String, Object> chainRow(Map<String, Object> a, Map<String, Object> b,
                                                Map<String, Object> c) {
        Map<String, Object> row = new HashMap<>();
        row.put("a", a);
        row.put("b", b);
        row.put("c", c);
        row.put("relationship", "a->b->c");
        return row;
    }

    @Test
    void sinkCallSiteLineResolvesPrimaryLocationToCallerHop() {
        Map<String, Object> row = chainRow(
                methodNode("com.ruoyi.web.controller.system.SysUserController", "importData",
                        "com.ruoyi.web.controller.system.SysUserController.importData"
                                + "(Lorg/springframework/web/multipart/MultipartFile;Z)", null),
                methodNode("com.ruoyi.system.service.impl.SysUserServiceImpl", "importUser",
                        "com.ruoyi.system.service.impl.SysUserServiceImpl.importUser"
                                + "(Ljava/util/List;Ljava/lang/Boolean;Ljava/lang/String;)", null),
                methodNode("org.slf4j.Logger", "error",
                        "org.slf4j.Logger.error(Ljava/lang/String;Ljava/lang/Exception;)", 500));

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                68L, null, "INTERNAL_FAST", null, null,
                "org\\\\.slf4j\\\\.Logger\\\\.error.*", row, null, null, false, null);

        assertEquals("com.ruoyi.system.service.impl.SysUserServiceImpl", finding.getFile(),
                "主位置文件应为调用方（倒数第二跳）");
        assertEquals(Integer.valueOf(500), finding.getLine(), "主位置行号应为 CALLS 边行号");
        assertEquals("importUser", finding.getMethodName(), "主位置方法应为调用 sink 的方法");

        // SINK EvidenceStep 应携带调用点属性
        List<com.codeaudit.code_audit_backend.analysis.EvidenceStep> sinkSteps = new ArrayList<>();
        for (com.codeaudit.code_audit_backend.analysis.EvidenceStep step : finding.getEvidence()) {
            if ("SINK".equals(step.getRole())) {
                sinkSteps.add(step);
            }
        }
        assertEquals(1, sinkSteps.size());
        Map<String, Object> attributes = sinkSteps.get(0).getAttributes();
        assertNotNull(attributes);
        assertEquals(Integer.valueOf(500), attributes.get("callSiteLine"));
        assertEquals(Boolean.TRUE, attributes.get("callSiteResolved"));
    }

    @Test
    void missingCallSiteLineKeepsSourceFallback() {
        Map<String, Object> row = chainRow(
                methodNode("com.ruoyi.web.controller.system.SysUserController", "importData",
                        "com.ruoyi.web.controller.system.SysUserController.importData"
                                + "(Lorg/springframework/web/multipart/MultipartFile;Z)", null),
                methodNode("com.ruoyi.system.service.impl.SysUserServiceImpl", "importUser",
                        "com.ruoyi.system.service.impl.SysUserServiceImpl.importUser"
                                + "(Ljava/util/List;Ljava/lang/Boolean;Ljava/lang/String;)", null),
                methodNode("org.slf4j.Logger", "error",
                        "org.slf4j.Logger.error(Ljava/lang/String;Ljava/lang/Exception;)", null));

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                68L, null, "INTERNAL_FAST", null, null,
                "org\\\\.slf4j\\\\.Logger\\\\.error.*", row, null, null, false, null);

        // 旧数据（边无行号）行为保持：回退链首 SOURCE
        assertEquals("com.ruoyi.web.controller.system.SysUserController", finding.getFile());
    }

    @Test
    void fileBackedSinkKeepsItsOwnLocation() {
        // XML 型 sink（如 ${params.dataScope}）自带文件/行号：不触发合成
        Map<String, Object> sinkProperties = new HashMap<>();
        sinkProperties.put("name", "selectUserList");
        sinkProperties.put("file", "ruoyi-system/src/main/resources/mapper/system/SysUserMapper.xml");
        sinkProperties.put("logicalId",
                "ruoyi-system/src/main/resources/mapper/system/SysUserMapper.xml#selectUserList");
        sinkProperties.put("line", 84);
        Map<String, Object> sink = new HashMap<>();
        sink.put("id", "68\u001fxml-sink");
        sink.put("name", "selectUserList");
        sink.put("properties", sinkProperties);
        Map<String, Object> row = chainRow(
                methodNode("com.ruoyi.web.controller.system.SysUserController", "list",
                        "com.ruoyi.web.controller.system.SysUserController.list(Lcom/ruoyi/common/core/domain/entity/SysUser;)", null),
                methodNode("com.ruoyi.system.service.impl.SysUserServiceImpl", "selectUserList",
                        "com.ruoyi.system.service.impl.SysUserServiceImpl.selectUserList"
                                + "(Lcom/ruoyi/common/core/domain/entity/SysUser;)", null),
                sink);

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                68L, null, "INTERNAL_FAST", null, null, ".*", row, null, null, false, null);

        assertTrue(finding.getFile().endsWith("SysUserMapper.xml"), "文件型 sink 保持自身位置");
        assertEquals(Integer.valueOf(84), finding.getLine());
    }
}
