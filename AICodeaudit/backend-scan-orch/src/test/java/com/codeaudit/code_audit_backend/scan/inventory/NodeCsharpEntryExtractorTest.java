package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/** Node.js + C# 入口提取器（多语言基准驱动，2026-11-01）。 */
class NodeCsharpEntryExtractorTest {

    @Test
    void expressRouteExtracted() {
        String src = "const express = require('express');\n"
            + "const app = express();\n"
            + "app.get('/orders/:orderId', (req, res) => { res.json({}); });\n"
            + "app.delete('/admin/users/all', (req, res) => { res.json({}); });\n"
            + "app.listen(3000);\n";
        List<EntryRecord> entries = NodeSourceEntryExtractor.extract(src, "server.js");
        assertTrue(entries.size() >= 2, "Express 路由应被提取: " + entries.size());
        assertTrue(entries.stream().anyMatch(e -> "express".equals(e.getFramework())
                && "GET".equals(e.getHttpMethod()) && e.getRoute().contains("orderId")));
        assertTrue(entries.stream().anyMatch(e -> "DELETE".equals(e.getHttpMethod())
                && e.getRoute().contains("admin")));
    }

    @Test
    void expressNamedHandlerUsesFunctionName() {
        // 调研 §10-4：具名回调引用的入口名应取真实 handler 函数名（跨流合并键对齐），
        // 匿名回调保持路由末段回落。
        String src = "const app = express();\n"
            + "app.get('/orders/:orderId', getOrderDetail);\n"
            + "app.post('/admin/users/all', (req, res) => { res.json({}); });\n";
        List<EntryRecord> entries = NodeSourceEntryExtractor.extract(src, "server.js");
        assertTrue(entries.stream().anyMatch(e -> "getOrderDetail".equals(e.getMethodName())
                && e.getLogicalId().contains("#getOrderDetail#")), "具名回调应取函数名");
        assertTrue(entries.stream().anyMatch(e -> "all".equals(e.getMethodName())
                && "POST".equals(e.getHttpMethod())), "匿名回调回落路由末段");
    }

    @Test
    void expressMiddlewareExtracted() {
        String src = "const { roleGuard } = require('./auth');\n"
            + "const app = express();\n"
            + "app.use(roleGuard);\n"
            + "app.get('/data', (req, res) => { res.json({}); });\n";
        List<EntryRecord> entries = NodeSourceEntryExtractor.extract(src, "server.js");
        assertTrue(entries.stream().anyMatch(e -> "roleGuard".equals(e.getMethodName())),
                "中间件 roleGuard 应被提取");
    }

    @Test
    void aspNetControllerRouteExtracted() {
        String src = "using Microsoft.AspNetCore.Mvc;\n"
            + "namespace Test {\n"
            + "    [ApiController]\n"
            + "    [Route(\"config\")]\n"
            + "    public class ConfigController : ControllerBase {\n"
            + "        [HttpPut(\"update\")]\n"
            + "        public IActionResult Update([FromQuery] string role, [FromBody] string config) {\n"
            + "            return Ok();\n"
            + "        }\n"
            + "    }\n"
            + "}\n";
        List<EntryRecord> entries = CsharpSourceEntryExtractor.extract(src, "ConfigController.cs");
        assertTrue(entries.size() >= 1, "ASP.NET 控制器路由应被提取: " + entries.size());
        EntryRecord entry = entries.stream()
                .filter(e -> "aspnet".equals(e.getFramework()) && "Update".equals(e.getMethodName()))
                .findFirst().orElse(null);
        assertNotNull(entry, "Update 方法应被提取");
        assertEquals("PUT", entry.getHttpMethod());
        assertTrue(entry.getRoute().contains("config"), "路由应含类级前缀: " + entry.getRoute());
        assertTrue(entry.getParamProfile().isTakesRoleParam(), "[FromQuery] role 应标角色参数");
    }
}
