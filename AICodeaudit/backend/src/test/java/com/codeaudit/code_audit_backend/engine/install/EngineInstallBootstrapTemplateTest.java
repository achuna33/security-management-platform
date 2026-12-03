package com.codeaudit.code_audit_backend.engine.install;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * bootstrap.sh.tpl 的 env.sh 分支必须覆盖 {@link EngineInstallSupport#specs()} 里的全部可安装引擎。
 * 缺分支时该引擎的 worker token 不会写入 env.sh，worker 以无鉴权方式启动
 * （CPP_SAST 曾因此漏配：server.py 在 CPP_WORKER_TOKEN 为空时放行全部端点）。
 * 新增可安装引擎而忘了补模板时，这里会先红。
 */
class EngineInstallBootstrapTemplateTest {

    /** 各 worker 实际读取的 token 环境变量名，与 docker-compose 中各 worker 的 environment 一致。 */
    private static final Map<String, String> WORKER_TOKEN_ENV = Collections.unmodifiableMap(new LinkedHashMap<String, String>() {{
        put("JAVA_DEEP", "JAVA_ANALYSIS_WORKER_ADMIN_TOKEN");
        put("GO_DEEP", "GO_ANALYSIS_WORKER_ADMIN_TOKEN");
        put("PHP_SAST", "PHP_WORKER_TOKEN");
        put("NODE_SAST", "NODE_WORKER_TOKEN");
        put("CSHARP_SAST", "CSHARP_WORKER_TOKEN");
        put("PYTHON_SAST", "PYTHON_WORKER_TOKEN");
        put("CPP_SAST", "CPP_WORKER_TOKEN");
        put("AI_MEM", "AI_AUDIT_WORKER_ADMIN_TOKEN");
    }});

    @Test
    void bootstrapCoversEveryInstallableEngine() throws IOException {
        String template = read(resolve("backend/src/main/resources/engine-install/bootstrap.sh.tpl"));
        assertFalse(EngineInstallSupport.specs().isEmpty(), "可安装引擎清单不应为空");

        List<String> missing = new ArrayList<String>();
        for (String engineCode : EngineInstallSupport.specs().keySet()) {
            // env.sh 的 case 分支独占一行，形如 `    CPP_SAST)`
            Pattern branch = Pattern.compile("(?m)^\\s*" + Pattern.quote(engineCode) + "\\)\\s*$");
            if (!branch.matcher(template).find()) {
                missing.add(engineCode);
            }
        }
        assertTrue(missing.isEmpty(), "bootstrap.sh.tpl 缺少引擎分支（worker token 不会下发）: " + missing);
    }

    @Test
    void everyBranchExportsTheTokenVariableItsWorkerReads() throws IOException {
        String template = read(resolve("backend/src/main/resources/engine-install/bootstrap.sh.tpl"));
        List<String> broken = new ArrayList<String>();
        for (Map.Entry<String, String> entry : WORKER_TOKEN_ENV.entrySet()) {
            String line = "export " + entry.getValue() + "='$WORKER_TOKEN'";
            if (!template.contains(line)) {
                broken.add(entry.getKey() + " -> " + line);
            }
        }
        assertTrue(broken.isEmpty(), "bootstrap.sh.tpl 未按 worker 读取的变量名下发 token: " + broken);
    }

    private static String read(Path file) throws IOException {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
    }

    /** 兼容从模块目录（backend/）或聚合根（AICodeaudit/）启动构建。 */
    private static Path resolve(String relative) {
        Path working = Paths.get("").toAbsolutePath();
        Path candidate = working.resolve(relative);
        if (Files.exists(candidate)) {
            return candidate;
        }
        return working.getParent() == null ? candidate : working.getParent().resolve(relative);
    }
}
