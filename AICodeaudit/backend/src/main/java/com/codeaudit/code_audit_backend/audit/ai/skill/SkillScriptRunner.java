package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.utils.SkillPackagePaths;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * 技能脚本执行器：以 {@code python3 -I <entry>} 隔离模式运行技能包内脚本。
 * <p>
 * 契约：stdin 传入 JSON 上下文；stdout 输出 JSON 结果
 * {@code {"status":"success","hints":[...],"data":{...}}} / {@code {"status":"failed","message":"..."}}。
 * {@code data.export}（可选）为消息级完整产物声明 {@code {"filename":..., "sections":[{title,header,rows}]}}，
 * 摘出后走独立配额（不截断），由上层持久化并提供下载。
 * 安全与稳定性：超时强杀、stdout/stderr 截断、工作目录限定技能包内、执行失败不抛出（结果带失败原因），
 * 审计链路对失败结果按「跳过脚本增强」处理（失败开放）。
 * <p>
 * 信任边界：技能包脚本等同服务端代码，仅管理员可导入（导入接口走 JWT 认证），务必只导入可信来源的 ZIP。
 */
@Service
@Slf4j
public class SkillScriptRunner {

    /** stderr 截断上限（字节）。 */
    private static final int MAX_STDERR_BYTES = 16 * 1024;

    private final ExecutorService ioExecutor = Executors.newCachedThreadPool(runnable -> {
        Thread thread = new Thread(runnable, "skill-script-io");
        thread.setDaemon(true);
        return thread;
    });

    @Value("${ai.skill.script-execution-enabled:true}")
    private boolean executionEnabled;

    /** 技能包根目录；缺省 config/skills，须与 SkillPackageService 一致 */
    @Value("${ai.skill.package-dir:}")
    private String packageDirConfig;

    @Value("${ai.skill.python-command:python3}")
    private String pythonCommand;

    @Value("${ai.skill.script-default-timeout-seconds:60}")
    private int defaultTimeoutSeconds;

    @Value("${ai.skill.script-max-timeout-seconds:300}")
    private int maxTimeoutSeconds;

    /** stdout 读取上限（字节）。字段默认值供非 Spring 构造（测试）兜底，@Value 覆盖；须高于 export 配额。 */
    @Value("${ai.skill.script-max-stdout-bytes:2097152}")
    private int maxStdoutBytes = 2 * 1024 * 1024;

    /** data 展示字段序列化截断上限（字符）。字段默认值供非 Spring 构造（测试）兜底，@Value 覆盖。 */
    @Value("${ai.skill.script-data-max-chars:4000}")
    private int maxDataJsonChars = 4000;

    /** data.export 序列化上限（字符），超限整块丢弃。字段默认值供非 Spring 构造（测试）兜底，@Value 覆盖。 */
    @Value("${ai.skill.script-export-max-chars:262144}")
    private int maxExportJsonChars = 256 * 1024;

    /** data.ingest（组件扫描快照）序列化上限（字符），超限整块丢弃。字段默认值供非 Spring 构造（测试）兜底。 */
    @Value("${ai.skill.script-ingest-max-chars:262144}")
    private int maxIngestJsonChars = 256 * 1024;

    /** cli+text 模式单条 hint 截断上限（字符）。字段默认值供非 Spring 构造（测试）兜底，@Value 覆盖。 */
    @Value("${ai.skill.script-cli-hints-max-chars:6000}")
    private int cliHintsMaxChars = 6000;

    /** 是否允许执行（全局开关）。 */
    public boolean isExecutionEnabled() {
        return executionEnabled;
    }

    /** 当前 python 命令（管理端展示/健康检查）。 */
    public String pythonCommand() {
        return pythonCommand;
    }

    /** 脚本默认执行超时秒数（管理端展示）。 */
    public int defaultTimeoutSeconds() {
        return defaultTimeoutSeconds;
    }

    /** 脚本执行超时上限秒数（管理端展示）。 */
    public int maxTimeoutSeconds() {
        return maxTimeoutSeconds;
    }

    /**
     * 执行技能包内脚本。entry 相对技能包根目录；仅支持已导入（目录存在）的技能包。
     */
    public SkillScriptOutcome run(SkillManifest manifest, SkillScriptDecl script, Map<String, Object> input) {
        SkillScriptOutcome outcome = new SkillScriptOutcome();
        long startedAt = System.currentTimeMillis();
        if (manifest == null || script == null) {
            outcome.setMessage("脚本声明缺失");
            return outcome;
        }
        if (!executionEnabled) {
            outcome.setMessage("技能脚本执行已被全局关闭（ai.skill.script-execution-enabled）");
            return outcome;
        }
        final Path rootDir;
        try {
            rootDir = SkillPackagePaths.skillDirIn(
                    SkillPackagePaths.resolveRoot(packageDirConfig), manifest.getId());
        } catch (IllegalArgumentException invalidId) {
            outcome.setMessage("技能 ID 非法");
            return outcome;
        }
        Path entryPath = rootDir.resolve(script.getEntry()).normalize();
        if (!entryPath.startsWith(rootDir)
                || Files.isSymbolicLink(rootDir)
                || Files.isSymbolicLink(entryPath)
                || !Files.isRegularFile(entryPath)) {
            outcome.setMessage("脚本入口不存在或越界: " + script.getEntry());
            return outcome;
        }
        try {
            Path realRoot = rootDir.toRealPath();
            Path realEntry = entryPath.toRealPath();
            if (!realEntry.startsWith(realRoot)) {
                outcome.setMessage("脚本入口不存在或越界: " + script.getEntry());
                return outcome;
            }
        } catch (IOException e) {
            outcome.setMessage("脚本入口不可读取: " + script.getEntry());
            return outcome;
        }
        int timeout = script.getTimeoutSeconds() > 0 ? script.getTimeoutSeconds() : defaultTimeoutSeconds;
        timeout = Math.max(1, Math.min(timeout, Math.max(1, maxTimeoutSeconds)));

        // cli 模式：argv 模板解析（占位符取自 stdin 上下文键；不可解析即拒绝执行，避免脚本扫描错误目标）
        java.util.List<String> cliArgs;
        if (script.isCliMode()) {
            cliArgs = resolveCliArgs(script, input);
            if (cliArgs == null) {
                outcome.setDurationMs(System.currentTimeMillis() - startedAt);
                outcome.setMessage("cli 参数占位符无法从上下文解析: " + script.getArgs());
                return outcome;
            }
        } else {
            cliArgs = java.util.Collections.emptyList();
        }
        String inputJson = JSON.toJSONString(input != null ? input : new LinkedHashMap<String, Object>());

        File stderrFile = null;
        try {
            stderrFile = File.createTempFile("skill-script-err-", ".log");
            java.util.List<String> command = new java.util.ArrayList<>();
            command.add(pythonCommand);
            command.add("-I");
            command.add(entryPath.toAbsolutePath().toString());
            command.addAll(cliArgs);
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.directory(rootDir.toFile());
            pb.redirectError(stderrFile);
            Process process = pb.start();
            // stdin 写入后关闭，脚本读完全量上下文（cli 模式脚本不读 stdin，同样关闭写端防挂起）
            try (java.io.OutputStream os = process.getOutputStream()) {
                if (!script.isCliMode()) {
                    os.write(inputJson.getBytes(StandardCharsets.UTF_8));
                }
            }
            Future<String> stdoutFuture = ioExecutor.submit(() -> readCapped(process.getInputStream(), maxStdoutBytes));
            boolean finished = process.waitFor(timeout, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                outcome.setTimedOut(true);
                outcome.setDurationMs(System.currentTimeMillis() - startedAt);
                outcome.setMessage("脚本执行超时（" + timeout + "s）已强制终止: " + script.getName());
                outcome.setStderrPreview(readStderrCapped(stderrFile));
                return outcome;
            }
            String stdout = stdoutFuture.get(10, TimeUnit.SECONDS);
            outcome.setExitCode(process.exitValue());
            outcome.setStderrPreview(readStderrCapped(stderrFile));
            outcome.setDurationMs(System.currentTimeMillis() - startedAt);
            if (process.exitValue() != 0) {
                outcome.setMessage("脚本退出码 " + process.exitValue());
                return outcome;
            }
            if (script.isCliMode()) {
                parseCliStdout(script, stdout, outcome);
            } else {
                parseStdout(stdout, outcome);
            }
            return outcome;
        } catch (Exception e) {
            outcome.setDurationMs(System.currentTimeMillis() - startedAt);
            outcome.setMessage("脚本执行异常: " + e.getMessage());
            log.warn("技能脚本执行异常 skill={} script={}: {}",
                    manifest.getId(), script.getName(), e.getMessage());
            return outcome;
        } finally {
            if (stderrFile != null && !stderrFile.delete()) {
                stderrFile.deleteOnExit();
            }
        }
    }

    /**
     * cli argv 模板解析：{@code {key}} 占位替换为上下文值（String 化）；任一占位符缺失/为空
     * 返回 null（调用方拒绝执行——宁可不跑也不让脚本落到错误目录）。
     */
    private static java.util.List<String> resolveCliArgs(SkillScriptDecl script, Map<String, Object> input) {
        java.util.List<String> args = script.getArgs();
        if (args == null || args.isEmpty()) {
            return java.util.Collections.emptyList();
        }
        java.util.List<String> resolved = new java.util.ArrayList<>(args.size());
        for (String template : args) {
            if (template == null) {
                continue;
            }
            java.util.regex.Matcher matcher =
                    java.util.regex.Pattern.compile("\\{(\\w+)}").matcher(template);
            StringBuilder sb = new StringBuilder();
            int last = 0;
            while (matcher.find()) {
                Object value = input != null ? input.get(matcher.group(1)) : null;
                if (value == null || String.valueOf(value).trim().isEmpty()) {
                    return null;
                }
                sb.append(template, last, matcher.start()).append(String.valueOf(value));
                last = matcher.end();
            }
            sb.append(template.substring(last));
            resolved.add(sb.toString());
        }
        return resolved;
    }

    /** cli 模式 stdout 包装：text → 截断后整体作为单条 hint；json → 解析为 data 对象（复用 stdio 配额）。 */
    private void parseCliStdout(SkillScriptDecl script, String stdout, SkillScriptOutcome outcome) {
        String trimmed = stdout != null ? stdout.trim() : "";
        if (trimmed.isEmpty()) {
            outcome.setMessage("脚本无 stdout 输出");
            return;
        }
        if (script.isJsonOutput()) {
            try {
                Object data = JSON.parse(trimmed);
                String dataJson = JSON.toJSONString(data);
                if (dataJson.length() > maxDataJsonChars) {
                    dataJson = dataJson.substring(0, maxDataJsonChars) + "...(truncated)";
                }
                outcome.setStatus(SkillScriptOutcome.STATUS_SUCCESS);
                outcome.setDataJson(dataJson);
                return;
            } catch (Exception e) {
                outcome.setMessage("cli json 输出解析失败: "
                        + (trimmed.length() > 200 ? trimmed.substring(0, 200) + "..." : trimmed));
                return;
            }
        }
        int limit = script.getHintsMaxChars() > 0 ? script.getHintsMaxChars() : cliHintsMaxChars;
        String hint = trimmed.length() > limit ? trimmed.substring(0, limit) + "...(truncated)" : trimmed;
        outcome.setStatus(SkillScriptOutcome.STATUS_SUCCESS);
        outcome.getHints().add(hint);
    }

    private void parseStdout(String stdout, SkillScriptOutcome outcome) {
        String trimmed = stdout != null ? stdout.trim() : "";
        if (trimmed.isEmpty()) {
            outcome.setMessage("脚本无 stdout 输出");
            return;
        }
        try {
            JSONObject json = JSONObject.parseObject(trimmed);
            String status = json.getString("status");
            outcome.setStatus(SkillScriptOutcome.STATUS_SUCCESS.equalsIgnoreCase(status == null ? "" : status.trim())
                    ? SkillScriptOutcome.STATUS_SUCCESS
                    : SkillScriptOutcome.STATUS_FAILED);
            String message = json.getString("message");
            if (message != null && !message.trim().isEmpty()) {
                outcome.setMessage(message.trim());
            }
            JSONArray hints = json.getJSONArray("hints");
            if (hints != null) {
                for (Object hint : hints) {
                    if (hint != null && !String.valueOf(hint).trim().isEmpty()) {
                        outcome.getHints().add(String.valueOf(hint).trim());
                    }
                }
            }
            Object data = json.get("data");
            if (data instanceof JSONObject) {
                // export（消息级完整产物下载）/ ingest（组件扫描快照落库）先于展示截断摘出，各走独立配额
                JSONObject dataObj = (JSONObject) data;
                extractQuotaBlock(dataObj, "export", maxExportJsonChars, "ai.skill.script-export-max-chars", outcome);
                extractQuotaBlock(dataObj, "ingest", maxIngestJsonChars, "ai.skill.script-ingest-max-chars", outcome);
                data = dataObj.isEmpty() ? null : dataObj;
            }
            if (data != null) {
                String dataJson = JSON.toJSONString(data);
                if (dataJson.length() > maxDataJsonChars) {
                    dataJson = dataJson.substring(0, maxDataJsonChars) + "...(truncated)";
                }
                outcome.setDataJson(dataJson);
            }
            if (outcome.isSuccess() && outcome.getHints().isEmpty()
                    && outcome.getDataJson() == null && outcome.getExportJson() == null
                    && outcome.getIngestJson() == null) {
                outcome.setMessage("脚本成功但未返回 hints/data");
            }
        } catch (Exception e) {
            outcome.setMessage("脚本 stdout 非合法 JSON: "
                    + (trimmed.length() > 200 ? trimmed.substring(0, 200) + "..." : trimmed));
        }
    }

    /** 摘出 data 内带独立配额的结构化块（export/ingest）；超限整块丢弃并在 message 注明。 */
    private void extractQuotaBlock(JSONObject dataObj, String key, int maxChars, String configKey,
                                   SkillScriptOutcome outcome) {
        Object block = dataObj.remove(key);
        if (block == null) {
            return;
        }
        String blockJson = JSON.toJSONString(block);
        if (blockJson.length() > maxChars) {
            outcome.setMessage(joinMessage(outcome.getMessage(),
                    "data." + key + " 超过 " + maxChars + " 字符上限，已丢弃（可调 " + configKey + "）"));
            return;
        }
        if ("export".equals(key)) {
            outcome.setExportJson(blockJson);
        } else {
            outcome.setIngestJson(blockJson);
        }
    }

    private static String joinMessage(String base, String addition) {
        return base == null || base.trim().isEmpty() ? addition : base + "；" + addition;
    }

    private static String readCapped(InputStream in, int maxBytes) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(chunk)) != -1) {
            int allowed = Math.min(read, maxBytes - total);
            if (allowed <= 0) {
                break;
            }
            buffer.write(chunk, 0, allowed);
            total += allowed;
        }
        // 丢弃超限剩余字节，避免脚本端写管道阻塞
        while (in.read(chunk) != -1) {
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String readStderrCapped(File file) {
        try {
            byte[] bytes = Files.readAllBytes(file.toPath());
            InputStream in = new ByteArrayInputStream(bytes);
            String text = readCapped(in, MAX_STDERR_BYTES);
            return text.trim();
        } catch (IOException e) {
            return "";
        }
    }
}
