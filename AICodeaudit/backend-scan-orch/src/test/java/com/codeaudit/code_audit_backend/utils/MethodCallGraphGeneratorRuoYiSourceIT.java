package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实源码回归锚点（AVUL-SAST-00015541 场景）：
 * RuoYi SysUserServiceImpl.importUser 的 catch 块在源文件第 500 行调用 log.error(msg, e)，
 * 调用图边应携带该行号。扫描包若不在本机（/tmp/ruoyi68/src）则跳过，不影响 CI。
 */
class MethodCallGraphGeneratorRuoYiSourceIT {

    private static final Path SOURCE = Paths.get(
            "/tmp/ruoyi68/src/ruoyi-system/src/main/java/com/ruoyi/system/service/impl/SysUserServiceImpl.java");

    @Test
    void importUserLogErrorEdgeCarriesLine500() throws Exception {
        Assumptions.assumeTrue(Files.exists(SOURCE),
                "本地无 RuoYi 扫描包，跳过真实源码回归");

        MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
        generator.analyzeJavaSource(
                new String(Files.readAllBytes(SOURCE), StandardCharsets.UTF_8),
                "com.ruoyi.system.service.impl.SysUserServiceImpl");

        Map<String, Integer> callSites = generator.snapshotEdgeCallSites();
        boolean found = false;
        for (Map.Entry<String, Integer> entry : callSites.entrySet()) {
            String key = entry.getKey();
            String caller = key.substring(0, key.indexOf('\u0000'));
            String callee = key.substring(key.indexOf('\u0000') + 1);
            if (caller.contains("importUser") && callee.contains("Logger.error")
                    && entry.getValue() == 500) {
                found = true;
                break;
            }
        }
        assertTrue(found, "importUser → Logger.error 边应携带第 500 行，实际: " + callSites);
    }
}
