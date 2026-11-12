package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-191 PR-F：Go 入口近似提取器单测——三种 Handler 形参形态（gin/echo/net-http）、
 * 中间件闭包命名（外层函数名$closure，与 GO_DEEP worker 方法名形态一致）、
 * 普通函数非入口。语料即战役 gateway-auth 形态。
 */
class GoSourceEntryExtractorTest {

    private static EntryRecord first(List<EntryRecord> records, String method) {
        for (EntryRecord record : records) {
            if (method.equals(record.getMethodName())) {
                return record;
            }
        }
        return null;
    }

    @Test
    void ginMiddlewareClosureNamedAfterEnclosingFunction() {
        String source = "package middleware\n\n"
                + "import (\n\t\"net/http\"\n\t\"github.com/gin-gonic/gin\"\n)\n\n"
                + "func AuthRequired() gin.HandlerFunc {\n"
                + "\treturn func(c *gin.Context) {\n"
                + "\t\ttoken := c.GetHeader(\"Authorization\")\n"
                + "\t\tif token == \"\" {\n"
                + "\t\t\tc.JSON(http.StatusUnauthorized, gin.H{\"error\": \"missing token\"})\n"
                + "\t\t}\n"
                + "\t\tc.Next()\n"
                + "\t}\n"
                + "}\n";
        List<EntryRecord> records = GoSourceEntryExtractor.extract(source, "middleware/ginauth.go");
        EntryRecord closure = first(records, "AuthRequired$closure");
        assertNotNull(closure, "gin 中间件闭包应被提取为入口（外层函数名$closure）");
        assertEquals("gin", closure.getFramework());
        assertEquals("AuthRequired", closure.getClassName());
        assertTrue(closure.getParamProfile().isWriteOperation(), "auth 形态函数应标写操作（会话变更面）");
    }

    @Test
    void netHttpAndEchoHandlers() {
        String nethttp = "package middleware\n\nimport \"net/http\"\n\n"
                + "func AuthMiddleware(next http.Handler) http.Handler {\n"
                + "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n";
        EntryRecord closure = first(GoSourceEntryExtractor.extract(nethttp, "middleware/netauth.go"),
                "AuthMiddleware$closure");
        assertNotNull(closure, "net-http 闭包 handler 应被提取");
        assertEquals("nethttp", closure.getFramework());

        String echo = "package middleware\n\nimport (\n\t\"net/http\"\n\t\"github.com/labstack/echo/v4\"\n)\n\n"
                + "func RequireToken(next echo.HandlerFunc) echo.HandlerFunc {\n"
                + "\treturn func(c echo.Context) error {\n"
                + "\t\treturn next(c)\n\t}\n}\n";
        EntryRecord echoClosure = first(GoSourceEntryExtractor.extract(echo, "middleware/echoauth.go"),
                "RequireToken$closure");
        assertNotNull(echoClosure, "echo 闭包 handler 应被提取");
        assertEquals("echo", echoClosure.getFramework());
    }

    @Test
    void plainGoFunctionIsNotEntry() {
        String source = "package util\n\n"
                + "func Add(a, b int) int {\n\treturn a + b\n}\n";
        assertEquals(0, GoSourceEntryExtractor.extract(source, "util/math.go").size(),
                "无 Handler 形参的普通 Go 函数不是入口");
    }

    @Test
    void testFilesAreNotEntries() {
        // gold-diff dev1 实测（2026-11-12）：APISIX ip_filter_test.go 的 6 个 Test* 闭包
        // 被提为入口，污染清单且挤占巡检预算——_test.go 一律不提取
        String source = "package filter\n\nimport \"github.com/gin-gonic/gin\"\n\n"
                + "func TestIPFilter_Handle(t *testing.T) {\n"
                + "\tgot := func(c *gin.Context) {\n\t\tc.Next()\n\t}\n"
                + "\t_ = got\n}\n";
        assertEquals(0, GoSourceEntryExtractor.extract(source, "filter/ip_filter_test.go").size(),
                "_test.go 测试闭包不是对外入口");
    }

    @Test
    void dropletMiddlewareHandleMethodIsControlPlaneEntry() {
        // gold-diff dev1 实测（2026-11-12）：apisix-dashboard 的 authentication.go 是
        // `(mw *AuthenticationMiddleware) Handle(ctx droplet.Context) error`——非
        // gin/echo/nethttp 三形态，漏洞本体文件此前零入口。droplet 形态应提取且直接
        // 视为鉴权控制面（middlewareShaped，过默认 floor）。
        String source = "package filter\n\nimport (\n\t\"github.com/shiningrush/droplet\"\n"
                + "\t\"github.com/shiningrush/droplet/middleware\"\n)\n\n"
                + "type AuthenticationMiddleware struct {\n\tmiddleware.BaseMiddleware\n}\n\n"
                + "func (mw *AuthenticationMiddleware) Handle(ctx droplet.Context) error {\n"
                + "\thttpReq := ctx.Get(middleware.KeyHttpRequest)\n"
                + "\treturn nil\n}\n";
        List<EntryRecord> records = GoSourceEntryExtractor.extract(source, "filter/authentication.go");
        EntryRecord handle = first(records, "Handle");
        assertNotNull(handle, "droplet Handle 方法应被提取为入口");
        assertEquals("droplet", handle.getFramework());
        assertTrue(handle.getParamProfile().isMiddlewareShaped(),
                "droplet Handle 是鉴权控制面形态");
        assertTrue(handle.getPriorityScore() >= 3,
                "droplet 中间件 score 应 ≥3 过默认 floor（实际 " + handle.getPriorityScore() + "）");
    }

    @Test
    void returnShapedMiddlewareFactoryScoresAboveDefaultFloor() {
        // gold-diff dev1 实测（2026-11-12）：APISIX CORS/IPFilter 等中间件是「无 next 参数、
        // 返回 gin.HandlerFunc」工厂形态——参数区匹配不到中间件信号 → score=1 进不了
        // 默认 floor=3，整类鉴权控制面巡检不到。返回类型段也应计入中间件形态。
        String source = "package filter\n\nimport (\n\t\"net/http\"\n\t\"github.com/gin-gonic/gin\"\n)\n\n"
                + "func CORS() gin.HandlerFunc {\n"
                + "\treturn func(c *gin.Context) {\n"
                + "\t\tc.Header(\"Access-Control-Allow-Origin\", \"*\")\n"
                + "\t\tc.Next()\n\t}\n}\n";
        EntryRecord closure = first(GoSourceEntryExtractor.extract(source, "filter/cors.go"),
                "CORS$closure");
        assertNotNull(closure, "返回形态中间件闭包应被提取");
        assertTrue(closure.getParamProfile().isMiddlewareShaped(),
                "返回 gin.HandlerFunc 的工厂是中间件形态（返回类型段识别）");
        assertTrue(closure.getPriorityScore() >= 3,
                "返回形态中间件 score 应 ≥3 过默认 floor（实际 " + closure.getPriorityScore() + "）");
    }

    @Test
    void middlewareShapedEntriesScoreAboveDefaultFloor() {
        // 基准评测 2026-10-30 缺口回归：函数名中性（无 auth/admin 字样）的鉴权中间件
        // 画像四信号全空 → score=1 被默认 floor=3 过滤（echo 盲区样本漏审根因）。
        // 中间件形态（HandlerFunc/Handler 参数）应兜底 +2 过 floor。
        String echo = "package middleware\n\nimport (\n\t\"net/http\"\n\t\"github.com/labstack/echo/v4\"\n)\n\n"
                + "func RequireToken(next echo.HandlerFunc) echo.HandlerFunc {\n"
                + "\treturn func(c echo.Context) error {\n"
                + "\t\treturn next(c)\n\t}\n}\n";
        EntryRecord echoClosure = first(GoSourceEntryExtractor.extract(echo, "middleware/handlepass.go"),
                "RequireToken$closure");
        assertNotNull(echoClosure);
        assertTrue(echoClosure.getParamProfile().isMiddlewareShaped(), "echo 中间件形态应被识别");
        assertTrue(echoClosure.getPriorityScore() >= 3,
                "中性名中间件 score 应 ≥3 过默认 floor（实际 " + echoClosure.getPriorityScore() + "）");

        String nethttp = "package middleware\n\nimport \"net/http\"\n\n"
                + "func GateLayer(next http.Handler) http.Handler {\n"
                + "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n";
        EntryRecord netClosure = first(GoSourceEntryExtractor.extract(nethttp, "middleware/gate.go"),
                "GateLayer$closure");
        assertNotNull(netClosure);
        assertTrue(netClosure.getParamProfile().isMiddlewareShaped(), "net-http Handler 中间件形态应被识别");
        assertTrue(netClosure.getPriorityScore() >= 3);

        // 非中间件入口不受影响：普通 handler（ResponseWriter+Request 直参）不带 middlewareShaped
        String plain = "package handler\n\nimport \"net/http\"\n\n"
                + "func ListItems(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(200)\n}\n";
        EntryRecord plainEntry = first(GoSourceEntryExtractor.extract(plain, "handler/list.go"), "ListItems");
        assertNotNull(plainEntry);
        assertFalse(plainEntry.getParamProfile().isMiddlewareShaped(),
                "直参 handler 不是中间件形态");
    }

    @Test
    void campaignCorpusGoEntriesAllCovered() throws Exception {
        // 战役 gateway-auth 语料同源（authz-logic-stat 8 个 Go 用例）：期望 8 个入口全识别
        java.io.File dir = new java.io.File(
                "src/test/resources/benchmark/authz-logic-stat/cases");
        String[][] expected = {
                {"GinAuthMiddlewareContinueVuln.go", "AuthRequired$closure"},
                {"GinAuthMiddlewareAbortSafe.go", "AuthRequired$closure"},
                {"NethttpAuthMiddlewareContinueVuln.go", "AuthMiddleware$closure"},
                {"NethttpAuthMiddlewareReturnSafe.go", "AuthMiddleware$closure"},
                {"EchoAuthMiddlewareContinueVuln.go", "RequireToken$closure"},
                // JWT 三个为纯函数（无 Handler 形参）——非入口，不参与巡检（Lib 层）
        };
        for (String[] pair : expected) {
            String source = new String(java.nio.file.Files.readAllBytes(
                    new java.io.File(dir, pair[0]).toPath()), java.nio.charset.StandardCharsets.UTF_8);
            assertNotNull(first(GoSourceEntryExtractor.extract(source, pair[0]), pair[1]),
                    pair[0] + " 应提取入口 " + pair[1]);
        }
    }
}
