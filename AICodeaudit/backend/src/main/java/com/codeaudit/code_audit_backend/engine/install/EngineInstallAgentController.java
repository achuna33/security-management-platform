package com.codeaudit.code_audit_backend.engine.install;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.EngineInstallCommand;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Map;

/**
 * 安装命令 Agent 端点（容器内 bootstrap 脚本调用；鉴权 = 路径中的一次性 token，
 * resolveActive 校验存在性/有效期/终态）。permitAll 见 SecurityConfig。
 */
@RestController
public class EngineInstallAgentController {

    private static final Logger log = LoggerFactory.getLogger(EngineInstallAgentController.class);

    private final EngineInstallService installService;
    private final EngineInstallProperties properties;

    public EngineInstallAgentController(EngineInstallService installService,
                                        EngineInstallProperties properties) {
        this.installService = installService;
        this.properties = properties;
    }

    /** 引导脚本：curl -fsSL .../bootstrap.sh | bash 的入口。 */
    @GetMapping(EngineInstallPaths.BOOTSTRAP)
    public ResponseEntity<String> bootstrap(@PathVariable("token") String token,
                                            HttpServletRequest request) {
        EngineInstallCommand command;
        try {
            command = requireEnabledAndResolve(token);
        } catch (EngineInstallService.InstallException e) {
            return textError(e);
        }
        String base = StringUtils.hasText(command.getServerBaseUrl())
                ? command.getServerBaseUrl()
                : EngineInstallService.normalizeBaseUrl(deriveRequestBase(request));
        String script = renderBootstrap(base, command.getToken());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, "text/x-shellscript; charset=utf-8")
                .header("X-Content-Type-Options", "nosniff")
                .body(script);
    }

    /** 安装配置：默认 JSON，?format=env 输出 KEY='value' 供 sh eval（免 jq）。 */
    @GetMapping(EngineInstallPaths.CONFIG)
    public ResponseEntity<String> config(@PathVariable("token") String token,
                                         @RequestParam(name = "format", defaultValue = "json") String format,
                                         HttpServletRequest request) {
        EngineInstallCommand command;
        try {
            command = requireEnabledAndResolve(token);
        } catch (EngineInstallService.InstallException e) {
            return textError(e);
        }
        Map<String, Object> config = installService.buildConfig(command, deriveRequestBase(request));
        if ("env".equals(format)) {
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(installService.buildConfigEnv(config));
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .body(JSON.toJSONString(config));
    }

    /** 引擎安装包下载（标记 DOWNLOADING）。 */
    @GetMapping(EngineInstallPaths.PACKAGE)
    public ResponseEntity<FileSystemResource> downloadPackage(@PathVariable("token") String token) {
        EngineInstallCommand command;
        Path file;
        try {
            command = requireEnabledAndResolve(token);
            file = installService.packageFile(command.getEngineCode());
            installService.markDownloading(command,
                    installService.distPackagesByCode().get(command.getEngineCode()).getString("version"));
        } catch (EngineInstallService.InstallException e) {
            return ResponseEntity.status(e.getStatus())
                    .header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_PLAIN_VALUE)
                    .body(null);
        }
        log.info("engine install package served: engine={} token={} file={}",
                command.getEngineCode(), command.getToken(), file.getFileName());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_OCTET_STREAM_VALUE)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + file.getFileName() + "\"")
                .body(new FileSystemResource(file));
    }

    /** 安装结果回传：phase=started|success|failed。 */
    @PostMapping(EngineInstallPaths.REPORT)
    public ResponseEntity<Map<String, Object>> report(@PathVariable("token") String token,
                                                      HttpServletRequest request) {
        EngineInstallCommand command;
        JSONObject body;
        try {
            command = requireEnabledAndResolve(token);
            body = readJson(request);
        } catch (EngineInstallService.InstallException e) {
            return EngineInstallAdminController.error(e);
        }
        String phase = body.getString("phase");
        String hostname = trimTo(body.getString("hostname"), 128);
        String ip = trimTo(body.getString("ip"), 64);
        Integer port = body.getInteger("port");
        Boolean artifactAccessible = body.getBoolean("artifactAccessible");
        String message = trimTo(body.getString("message"), 1024);
        String logTail = trimTo(body.getString("logTail"), 2048);
        installService.report(command, phase, hostname, ip, port, artifactAccessible, message, logTail);
        log.info("engine install report: engine={} token={} phase={} host={}:{} artifact={}",
                command.getEngineCode(), command.getToken(), phase, hostname, port, artifactAccessible);
        Map<String, Object> ack = new java.util.LinkedHashMap<String, Object>();
        ack.put("accepted", Boolean.TRUE);
        return ResponseEntity.ok(ack);
    }

    // ── 内部────────────────────────────────────────────────────────

    private EngineInstallCommand requireEnabledAndResolve(String token) {
        if (!properties.isEnabled()) {
            throw new EngineInstallService.InstallException(503, "engine install disabled");
        }
        return installService.resolveActive(token);
    }

    private String renderBootstrap(String baseUrl, String token) {
        try {
            ClassPathResource resource = new ClassPathResource(properties.getBootstrapTemplate());
            byte[] raw = readAll(resource.getInputStream());
            String template = new String(raw, StandardCharsets.UTF_8);
            return template.replace("{{BASE_URL}}", baseUrl).replace("{{TOKEN}}", token);
        } catch (IOException e) {
            throw new EngineInstallService.InstallException(500, "bootstrap template unreadable: "
                    + e.getMessage());
        }
    }

    private static JSONObject readJson(HttpServletRequest request) {
        try {
            byte[] raw = readAll(request.getInputStream());
            if (raw.length > 16384) {
                throw new EngineInstallService.InstallException(413, "report body exceeds 16KB");
            }
            JSONObject json = JSON.parseObject(new String(raw, StandardCharsets.UTF_8));
            if (json == null) {
                throw new EngineInstallService.InstallException(400, "invalid JSON");
            }
            return json;
        } catch (EngineInstallService.InstallException e) {
            throw e;
        } catch (Exception e) {
            throw new EngineInstallService.InstallException(400, "invalid JSON");
        }
    }

    /** Java 8 兼容的流全量读取（对齐 EngineHeartbeatController.readBody 模式）。 */
    private static byte[] readAll(java.io.InputStream in) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static String deriveRequestBase(HttpServletRequest request) {
        String scheme = request.getScheme();
        String host = request.getServerName();
        int port = request.getServerPort();
        StringBuilder sb = new StringBuilder(scheme).append("://").append(host);
        if (port > 0 && port != 80 && port != 443) {
            sb.append(":").append(port);
        }
        return sb.toString();
    }

    private static String trimTo(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static ResponseEntity<String> textError(EngineInstallService.InstallException e) {
        return ResponseEntity.status(e.getStatus())
                .header(HttpHeaders.CONTENT_TYPE, "text/plain; charset=utf-8")
                .body("# install command unavailable: " + e.getMessage() + "\nexit 1\n");
    }
}
