package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-123：verify_no_callers——调用点权威核查。
 * 目标用例：AVUL-SAST-00015624（HttpUtils.sendPost 全项目零调用，模型守约不敢判），
 * 工具应给出带覆盖统计的 zeroHit=true，让「零调用者」升级为「证明不可达」。
 */
class VerifyNoCallersToolTest {

    @Test
    void parseMethodRef_variants() {
        VerifyNoCallersTool.MethodRef a = VerifyNoCallersTool.parseMethodRef(
                "com.ruoyi.common.utils.http.HttpUtils.sendPost(Ljava/lang/String;Ljava/lang/String;)");
        assertNotNull(a);
        assertEquals("sendPost", a.methodName);
        assertEquals("HttpUtils", a.classSimpleName);

        VerifyNoCallersTool.MethodRef b = VerifyNoCallersTool.parseMethodRef(
                "com.ruoyi.common.utils.http.HttpUtils.sendPost");
        assertEquals("sendPost", b.methodName);
        assertEquals("HttpUtils", b.classSimpleName);

        // 纯类 FQN（无方法名）/ 大写开头 / 空串 → 拒绝
        assertNull(VerifyNoCallersTool.parseMethodRef("com.ruoyi.HttpUtils"));
        assertNull(VerifyNoCallersTool.parseMethodRef("  "));
    }

    @Test
    void zeroHit_whenNoCallerAnywhere(@TempDir Path dir) throws Exception {
        try (ProjectArchiveSession session = openZip(dir, "zero.zip", false)) {
            JSONObject result = runTool(session, "com.ruoyi.common.utils.http.HttpUtils.sendPost");
            assertTrue(result.getBooleanValue("zeroHit"));
            assertEquals(0, result.getIntValue("callSites"));
            assertEquals(0, result.getIntValue("ambiguousMentions"));
            assertEquals(3, result.getIntValue("scannedFiles"));
            assertTrue(result.getJSONArray("modules").contains("ruoyi-common"));
            assertTrue(result.getString("verdictHint").contains("不可达"));
            assertTrue(result.getString("verdictHint").contains("不是漏洞"));
        }
    }

    @Test
    void detectsRealCallerAndExcludesDeclaringFile(@TempDir Path dir) throws Exception {
        try (ProjectArchiveSession session = openZip(dir, "hit.zip", true)) {
            JSONObject result = runTool(session, "com.ruoyi.common.utils.http.HttpUtils.sendPost");
            assertFalse(result.getBooleanValue("zeroHit"));
            assertEquals(1, result.getIntValue("callSites"));
            // 声明类自身文件被排除：HttpUtils.java 里的定义行不进命中
            assertTrue(result.getJSONArray("declaringFilesExcluded").toString().contains("HttpUtils.java"));
            assertTrue(result.getIntValue("excludedLinesInDeclaringFiles") > 0);
            JSONObject first = result.getJSONArray("hits").getJSONObject(0);
            assertTrue(first.getString("file").contains("FooService.java"));
            assertEquals("call", first.getString("kind"));
        }
    }

    @Test
    void missingContextOrMethod_rejected() {
        VerifyNoCallersTool tool = new VerifyNoCallersTool();
        assertTrue(tool.execute(new HashMap<String, Object>())
                .startsWith("TOOL_ERROR"));
        Map<String, Object> args = new HashMap<>();
        args.put("context", new Object()); // 非 NativeAgentAuditContext
        assertTrue(tool.execute(args).startsWith("TOOL_ERROR"));
    }

    private static JSONObject runTool(ProjectArchiveSession session, String methodRef) {
        VerifyNoCallersTool tool = new VerifyNoCallersTool();
        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setProjectId(68L);
        ctx.setDefectId(92972L);
        ctx.setArchiveSession(session);
        Map<String, Object> args = new HashMap<>();
        args.put("context", ctx);
        args.put("method", methodRef);
        String out = tool.execute(args);
        return JSONObject.parseObject(out);
    }

    /** withCaller=false：全项目无人调用 sendPost；true：FooService 调用一次。 */
    private static ProjectArchiveSession openZip(Path dir, String uuid, boolean withCaller) throws Exception {
        Path zip = dir.resolve(uuid);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(zos, "ruoyi-common/src/main/java/com/ruoyi/common/utils/http/HttpUtils.java",
                    "package com.ruoyi.common.utils.http;\n"
                            + "public class HttpUtils {\n"
                            + "    public static String sendPost(String url, String param) { return url; }\n"
                            + "    public static String sendGet(String url, String param) { return url; }\n"
                            + "}\n");
            put(zos, "ruoyi-admin/src/main/java/com/ruoyi/web/FooService.java",
                    withCaller
                            ? "package com.ruoyi.web;\n"
                                    + "import com.ruoyi.common.utils.http.HttpUtils;\n"
                                    + "public class FooService {\n"
                                    + "    public String call() { return HttpUtils.sendPost(\"http://x\", \"a=1\"); }\n"
                                    + "}\n"
                            : "package com.ruoyi.web;\n"
                                    + "public class FooService {\n"
                                    + "    public String call() { return \"none\"; }\n"
                                    + "}\n");
            put(zos, "ruoyi-common/src/main/java/com/ruoyi/common/utils/Bar.java",
                    "package com.ruoyi.common.utils;\npublic class Bar { }\n");
        }
        return ProjectArchiveSession.open(dir.toString(), uuid, null);
    }

    private static void put(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes("UTF-8"));
        zos.closeEntry();
    }
}
