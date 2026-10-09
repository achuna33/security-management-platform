package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * M4/TODO-099：卫生规则组（hygiene）——配置/密码学/传输类缺陷的第二检测面。
 *
 * <p>背景：污点引擎只覆盖「数据流」漏洞，弱随机、TLS 校验关闭、硬编码默认密钥、
 * cookie 属性缺失、调试模式这些真实项目高频问题（buildadmin 24 条漏报中占 5+ 条）
 * 不存在污点流，任何 sink 规则都不会报。本服务以文本级规则（按文件逐行）补该检测面，
 * 语言无关，随主管线对所有引擎执行。
 *
 * <p>规则（ruleCode → 检测语义）：
 * <ul>
 *   <li>hygiene-tls-verify-disabled：Guzzle/Curl/Node 关闭证书校验（verify=&gt;false / CURLOPT_SSL_VERIFYPEER,false / rejectUnauthorized:false）</li>
 *   <li>hygiene-weak-random-in-auth：mt_rand/uniqid/rand 用于 token/key/secret/salt 语境</li>
 *   <li>hygiene-hardcoded-default-key：已知开源默认密钥字典 + 配置文件中的硬编码密钥</li>
 *   <li>hygiene-cookie-flags-off：cookie httponly/secure/samesite 显式关闭</li>
 *   <li>hygiene-debug-enabled：.env 系文件与 config 中调试开关显式开启</li>
 * </ul>
 */
@Service
@Slf4j
public class HygieneRuleScanService {

    /** 每文件扫描上限（4MB，与轻量文本检测器口径一致）。 */
    private static final long MAX_FILE_CHARS = 4L * 1024L * 1024L;
    /** 单规则每文件命中上限（防大文件刷屏）。 */
    private static final int MAX_HITS_PER_RULE_PER_FILE = 3;
    /** 文件总数帽（防巨型制品拖慢管线）。 */
    private static final int MAX_FILES = 20000;

    /** 已知开源默认密钥字典（buildadmin 等：出厂 key 全网相同，未走安装器的部署全部残留）。 */
    private static final List<String> KNOWN_DEFAULT_KEYS = Arrays.asList(
            "tcbDgmqLVzuAdNH39o0QnhOisvSCFZ7I");

    private static final Pattern PHP_TLS_VERIFY_OFF = Pattern.compile(
            "['\"]verify['\"]\\s*=>\\s*false");
    private static final Pattern CURL_VERIFY_OFF = Pattern.compile(
            "CURLOPT_SSL_VERIFYPEER\\s*(?:,|=>\\s*)\\s*(?:false|0|FALSE)\\b");
    private static final Pattern NODE_TLS_VERIFY_OFF = Pattern.compile(
            "rejectUnauthorized\\s*:\\s*false");
    private static final Pattern WEAK_RANDOM = Pattern.compile(
            "\\b(mt_rand|uniqid|rand)\\s*\\(");
    private static final Pattern AUTH_CONTEXT = Pattern.compile(
            "(?i)(token|secret|salt|api_?key|session_?id|csrf)");
    private static final Pattern HARDCODED_KEY = Pattern.compile(
            "['\"]?(key|secret|api_?key|apikey|password|private_?key)['\"]?\\s*=>\\s*['\"]([A-Za-z0-9+/_-]{24,})['\"]");
    private static final Pattern COOKIE_FLAGS_OFF = Pattern.compile(
            "['\"](httponly|secure|samesite)['\"]\\s*=>\\s*(false|''|\"\")");
    private static final Pattern DEBUG_ON_ENV = Pattern.compile(
            "(?i)^\\s*APP_DEBUG\\s*=\\s*true\\s*$");
    private static final Pattern DEBUG_ON_CONFIG = Pattern.compile(
            "['\"](app_)?debug['\"]\\s*=>\\s*true");

    @Value("${analysis.hygiene-rules-enabled:true}")
    private boolean hygieneRulesEnabled;

    /** 规则描述：落 description（AI 复核与人工分诊的上下文）。 */
    private static final Map<String, String> RULE_DESCRIPTIONS;

    static {
        RULE_DESCRIPTIONS = new LinkedHashMap<String, String>();
        RULE_DESCRIPTIONS.put("hygiene-tls-verify-disabled",
                "出站 HTTPS 请求关闭了证书校验（verify=false / CURLOPT_SSL_VERIFYPEER=false / rejectUnauthorized:false）。"
                        + "中间人可替换响应体——若该通道用于下载并执行内容（模块市场/插件安装）或携带 API Key，可升级为 RCE/凭据窃取。");
        RULE_DESCRIPTIONS.put("hygiene-weak-random-in-auth",
                "认证/会话语境使用了非加密安全随机源（mt_rand/uniqid/rand）。MT19937 状态可被跨请求观测恢复，"
                        + "长期有效的 token/refresh token 面临可预测风险。应改用 random_bytes(32)/random_int。");
        RULE_DESCRIPTIONS.put("hygiene-hardcoded-default-key",
                "配置文件中存在硬编码密钥（或已知开源项目出厂默认密钥）。开源仓库人人可读，"
                        + "未走安装器随机化的部署全部共享同一密钥，签名/加密形同公开。");
        RULE_DESCRIPTIONS.put("hygiene-cookie-flags-off",
                "Cookie 安全属性显式关闭（httponly/secure/samesite）。XSS 窃取会话、明文传输、跨站携带的攻击面全部打开。");
        RULE_DESCRIPTIONS.put("hygiene-debug-enabled",
                "调试模式显式开启（APP_DEBUG=true / debug=>true）。生产环境将泄露堆栈、路径、SQL 与环境变量。");
    }

    /** 扫描结果（findings + 计数，供管线 stage 透出）。 */
    public static final class HygieneScanResult {
        public final List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        public int scannedFiles;
        public Map<String, Integer> ruleHits = new LinkedHashMap<String, Integer>();
    }

    /**
     * 扫描制品（zip 读 entry 流 / 目录遍历），产出卫生规则 findings。
     * 任何异常都吞掉并返回已收集部分——卫生规则是增强面，不阻塞主管线。
     */
    public HygieneScanResult scan(Path artifactPath, Long projectId) {
        HygieneScanResult result = new HygieneScanResult();
        if (!hygieneRulesEnabled || artifactPath == null || !Files.exists(artifactPath)) {
            return result;
        }
        try {
            Path normalized = artifactPath.toAbsolutePath().normalize();
            String name = normalized.getFileName() != null ? normalized.getFileName().toString() : "";
            String lower = name.toLowerCase();
            if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war")) {
                scanZip(normalized, projectId, result);
            } else if (Files.isDirectory(normalized)) {
                scanDirectory(normalized, projectId, result);
            }
        } catch (Exception e) {
            log.warn("[HygieneRules] 卫生规则扫描失败（不阻塞管线）path={} reason={}",
                    artifactPath, e.getMessage());
        }
        return result;
    }

    private void scanZip(Path zipPath, Long projectId, HygieneScanResult result) throws IOException {
        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements() && result.scannedFiles < MAX_FILES) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName().replace('\\', '/');
                if (!isTargetFile(entryName) || inSkippedDir(entryName)) {
                    continue;
                }
                result.scannedFiles++;
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(zip.getInputStream(entry), StandardCharsets.UTF_8))) {
                    scanText(entryName, reader, projectId, result);
                } catch (Exception ignored) {
                    // 单文件读取失败跳过
                }
            }
        }
    }

    private void scanDirectory(Path root, Long projectId, HygieneScanResult result) throws IOException {
        try (Stream<Path> paths = Files.walk(root, 6)) {
            for (Path file : (Iterable<Path>) paths::iterator) {
                if (result.scannedFiles >= MAX_FILES) {
                    break;
                }
                if (!Files.isRegularFile(file)) {
                    continue;
                }
                String relative = root.relativize(file.toAbsolutePath().normalize()).toString().replace('\\', '/');
                if (!isTargetFile(relative) || inSkippedDir(relative)) {
                    continue;
                }
                result.scannedFiles++;
                try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                    scanText(relative, reader, projectId, result);
                } catch (Exception ignored) {
                    // 单文件读取失败跳过
                }
            }
        }
    }

    private static boolean inSkippedDir(String entryName) {
        return entryName.contains("node_modules/") || entryName.contains("vendor/")
                || entryName.contains("/dist/") || entryName.contains("/.git/")
                || entryName.startsWith(".git/") || entryName.contains("__MACOSX");
    }

    /** 目标文件：源代码与配置（.php/.js/.ts/.go 与 .env 系环境文件）。 */
    private static boolean isTargetFile(String entryName) {
        String lower = entryName.toLowerCase();
        if (lower.endsWith(".php") || lower.endsWith(".js") || lower.endsWith(".ts")
                || lower.endsWith(".mjs") || lower.endsWith(".cjs") || lower.endsWith(".go")) {
            return true;
        }
        // .env / .env.example / .env.local 等环境文件
        String fileName = lower.contains("/") ? lower.substring(lower.lastIndexOf('/') + 1) : lower;
        return fileName.equals(".env") || fileName.startsWith(".env.");
    }

    /** 逐文件规则执行（行号级证据；弱随机规则带 ±3 行语境窗口）。 */
    private void scanText(String file, BufferedReader reader, Long projectId,
                          HygieneScanResult result) throws IOException {
        List<String> lines = new ArrayList<String>();
        String line;
        long chars = 0;
        while ((line = reader.readLine()) != null) {
            chars += line.length();
            if (chars > MAX_FILE_CHARS) {
                return; // 超大文件跳过（与轻量检测器口径一致）
            }
            lines.add(line);
        }
        String lowerFile = file.toLowerCase();
        String fileName = lowerFile.contains("/")
                ? lowerFile.substring(lowerFile.lastIndexOf('/') + 1) : lowerFile;
        boolean envLike = fileName.equals(".env") || fileName.startsWith(".env.");
        boolean configLike = lowerFile.contains("/config/") || fileName.contains("config");

        Map<String, Integer> hits = new LinkedHashMap<String, Integer>();
        Map<String, Integer> firstLines = new LinkedHashMap<String, Integer>();
        for (int i = 0; i < lines.size(); i++) {
            String current = lines.get(i);
            // TLS 校验关闭（源码文件）
            if (!envLike && firstMatch(PHP_TLS_VERIFY_OFF, current) != null) {
                record(hits, firstLines, "hygiene-tls-verify-disabled", i);
            } else if (!envLike && firstMatch(CURL_VERIFY_OFF, current) != null) {
                record(hits, firstLines, "hygiene-tls-verify-disabled", i);
            } else if (!envLike && firstMatch(NODE_TLS_VERIFY_OFF, current) != null) {
                record(hits, firstLines, "hygiene-tls-verify-disabled", i);
            }
            // 弱随机（源码 + 认证语境窗口）
            if (!envLike && firstMatch(WEAK_RANDOM, current) != null && authContextNear(lines, i)) {
                record(hits, firstLines, "hygiene-weak-random-in-auth", i);
            }
            // 硬编码密钥（配置形态文件）
            if (!envLike && (configLike || fileName.contains("buildadmin"))) {
                Matcher keyMatch = HARDCODED_KEY.matcher(current);
                if (keyMatch.find() && !isLikelyPlaceholder(keyMatch.group(2))) {
                    record(hits, firstLines, "hygiene-hardcoded-default-key", i);
                }
                for (String known : KNOWN_DEFAULT_KEYS) {
                    if (current.contains(known)) {
                        record(hits, firstLines, "hygiene-hardcoded-default-key", i);
                        break;
                    }
                }
            }
            // cookie 属性关闭（配置）
            if (!envLike && firstMatch(COOKIE_FLAGS_OFF, current) != null) {
                record(hits, firstLines, "hygiene-cookie-flags-off", i);
            }
            // 调试开启（.env / config）
            if (envLike && DEBUG_ON_ENV.matcher(current).matches()) {
                record(hits, firstLines, "hygiene-debug-enabled", i);
            } else if (!envLike && configLike && firstMatch(DEBUG_ON_CONFIG, current) != null) {
                record(hits, firstLines, "hygiene-debug-enabled", i);
            }
        }
        for (Map.Entry<String, Integer> entry : hits.entrySet()) {
            String ruleCode = entry.getKey();
            Integer firstLine = firstLines.get(ruleCode);
            result.findings.add(buildFinding(ruleCode, file,
                    firstLine != null ? firstLine : 1, entry.getValue(), projectId));
            result.ruleHits.merge(ruleCode, 1, Integer::sum);
        }
    }

    private void record(Map<String, Integer> hits, Map<String, Integer> firstLines,
                        String ruleCode, int lineIndex) {
        int count = hits.getOrDefault(ruleCode, 0);
        if (count >= MAX_HITS_PER_RULE_PER_FILE) {
            return;
        }
        hits.put(ruleCode, count + 1);
        firstLines.putIfAbsent(ruleCode, lineIndex + 1);
    }

    /** 弱随机语境：当前行或 ±3 行窗口内出现认证相关命名。 */
    private static boolean authContextNear(List<String> lines, int index) {
        if (AUTH_CONTEXT.matcher(lines.get(index)).find()) {
            return true;
        }
        for (int i = Math.max(0, index - 3); i <= Math.min(lines.size() - 1, index + 3); i++) {
            if (AUTH_CONTEXT.matcher(lines.get(i)).find()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLikelyPlaceholder(String value) {
        String lower = value.toLowerCase();
        return lower.contains("change") || lower.contains("changeme") || lower.contains("your")
                || lower.contains("xxx") || lower.contains("example") || lower.contains("placeholder")
                || lower.matches("[0-9]+");
    }

    private static String firstMatch(Pattern pattern, String line) {
        Matcher matcher = pattern.matcher(line);
        return matcher.find() ? matcher.group() : null;
    }

    private static VulnerabilityDTO buildFinding(String ruleCode, String file, int line,
                                                 int hits, Long projectId) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setProjectId(projectId);
        dto.setType(ruleCodeToType(ruleCode));
        dto.setName(ruleCodeToTitle(ruleCode));
        dto.setSeverity(ruleCodeToSeverity(ruleCode));
        dto.setStatus("open");
        dto.setFile(file);
        dto.setLine(String.valueOf(line));
        dto.setMethodName("");
        dto.setSourceLink("");
        dto.setDetectedTime(java.time.LocalDateTime.now());
        dto.setDescription(RULE_DESCRIPTIONS.getOrDefault(ruleCode, "")
                + (hits > 1 ? "（本文件共 " + hits + " 处命中，首处见行号）" : ""));
        dto.setRecommendation("参见规则描述中的修复建议。");
        dto.setFindingFingerprint("hygiene|v1|" + ruleCode + "|" + file + "|" + line);
        dto.setEngine("HYGIENE_SAST");
        return dto;
    }

    private static String ruleCodeToType(String ruleCode) {
        switch (ruleCode) {
            case "hygiene-tls-verify-disabled":
                return "INSECURE_TRANSPORT";
            case "hygiene-weak-random-in-auth":
                return "WEAK_RANDOM";
            case "hygiene-hardcoded-default-key":
                return "HARDCODED_SECRET";
            case "hygiene-cookie-flags-off":
                return "COOKIE_SECURITY";
            case "hygiene-debug-enabled":
                return "INFO_EXPOSURE";
            default:
                return "HYGIENE";
        }
    }

    private static String ruleCodeToSeverity(String ruleCode) {
        switch (ruleCode) {
            case "hygiene-tls-verify-disabled":
                return "high";
            case "hygiene-weak-random-in-auth":
                return "high";
            case "hygiene-hardcoded-default-key":
                return "medium";
            case "hygiene-cookie-flags-off":
                return "medium";
            default:
                return "medium";
        }
    }

    private static String ruleCodeToTitle(String ruleCode) {
        switch (ruleCode) {
            case "hygiene-tls-verify-disabled":
                return "出站 TLS 证书校验已关闭";
            case "hygiene-weak-random-in-auth":
                return "认证语境使用非加密安全随机源";
            case "hygiene-hardcoded-default-key":
                return "硬编码/出厂默认密钥";
            case "hygiene-cookie-flags-off":
                return "Cookie 安全属性关闭";
            case "hygiene-debug-enabled":
                return "调试模式开启";
            default:
                return "卫生规则命中";
        }
    }
}
