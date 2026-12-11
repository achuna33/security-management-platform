package com.codeaudit.javaanalysisworker.cli;

import com.codeaudit.javaanalysisworker.analysis.ArtifactTextExtractor;
import com.codeaudit.javaanalysisworker.analysis.JavaDeepAnalyzer;
import com.codeaudit.javaanalysisworker.analysis.RulePackParser;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 独立 CLI 扫描入口（{@code --cli} 分派，不启动 Spring 容器、不依赖平台部署）。
 *
 * 用法：
 *   java -jar java-analysis-worker-*.jar --cli --source &lt;目录或压缩包&gt; [--rulepack rule.json]
 *        [--out report] [--format json|md|both]
 *
 * 退出码：0 = 无发现；1 = 存在发现；2 = 参数或执行错误。
 */
public final class ScanCli {

    /** 内置默认规则包（由 backend-scan-orch 的 DefaultSastRuleCatalog 导出，见 DefaultJavaDeepRulePackSyncTest）。 */
    static final String DEFAULT_RULE_PACK_RESOURCE = "/cli-default-rulepack.json";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final DateTimeFormatter RUN_ID_FORMAT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private final PrintStream out;
    private final PrintStream err;

    private ScanCli(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    /** 供 JavaAnalysisWorkerApplication 以 --cli 分派调用；无独立 main，避免 fat jar 主类歧义。 */
    public static int run(String[] args) {
        return new ScanCli(System.out, System.err).execute(args);
    }

    private int execute(String[] args) {
        String source = null;
        String rulePackFile = null;
        String outPrefix = "scan-report";
        String format = "both";
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--cli".equals(arg)) {
                continue;
            } else if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage(out);
                return 0;
            } else if ("--source".equals(arg)) {
                source = valueOf(args, ++i, arg);
            } else if ("--rulepack".equals(arg)) {
                rulePackFile = valueOf(args, ++i, arg);
            } else if ("--out".equals(arg)) {
                outPrefix = valueOf(args, ++i, arg);
            } else if ("--format".equals(arg)) {
                format = valueOf(args, ++i, arg);
            } else {
                err.println("未知参数: " + arg);
                printUsage(err);
                return 2;
            }
        }
        if (source == null) {
            err.println("缺少 --source 参数");
            printUsage(err);
            return 2;
        }
        String normalizedFormat = format.toLowerCase(Locale.ROOT);
        if (!"json".equals(normalizedFormat) && !"md".equals(normalizedFormat) && !"both".equals(normalizedFormat)) {
            err.println("无效 --format: " + format + "（可选 json | md | both）");
            return 2;
        }
        Path sourcePath = Paths.get(source).toAbsolutePath().normalize();
        if (!Files.exists(sourcePath)) {
            err.println("待扫描路径不存在: " + sourcePath);
            return 2;
        }

        Map<String, Object> rulePack;
        try {
            rulePack = loadRulePack(rulePackFile);
        } catch (IOException e) {
            err.println("加载规则包失败: " + e.getMessage());
            return 2;
        }

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("cli-" + LocalDateTime.now().format(RUN_ID_FORMAT));
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setLanguage("java");
        request.setArtifactPath(sourcePath.toString());
        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put("rulePack", rulePack);
        request.setAnalyzerOptions(analyzerOptions);

        long start = System.currentTimeMillis();
        AnalysisResult result;
        try {
            JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
            result = analyzer.analyze(request);
        } catch (Exception e) {
            err.println("扫描执行失败: " + e);
            e.printStackTrace(err);
            return 2;
        }
        long elapsedMs = System.currentTimeMillis() - start;

        List<Object> findings = result.getFindings();
        int findingCount = findings == null ? 0 : findings.size();
        try {
            if ("json".equals(normalizedFormat) || "both".equals(normalizedFormat)) {
                Path jsonPath = Paths.get(outPrefix + ".json");
                CliReportWriter.writeJson(result, jsonPath);
                out.println("JSON 报告: " + jsonPath);
            }
            if ("md".equals(normalizedFormat) || "both".equals(normalizedFormat)) {
                Path mdPath = Paths.get(outPrefix + ".md");
                CliReportWriter.writeMarkdown(result, mdPath, sourcePath.toString());
                out.println("Markdown 报告: " + mdPath);
            }
        } catch (IOException e) {
            err.println("写报告失败: " + e.getMessage());
            return 2;
        }

        out.println();
        out.println("扫描完成: " + findingCount + " 个发现（引擎 " + result.getAnalyzerVersion()
                + "，规则包 " + result.getModelPackVersion() + "，耗时 " + elapsedMs + "ms）");
        printSeveritySummary(findings);
        if (result.getWarnings() != null && !result.getWarnings().isEmpty()) {
            out.println("警告: " + result.getWarnings().size() + " 条（详见 JSON 报告 warnings 字段）");
        }
        return findingCount > 0 ? 1 : 0;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> loadRulePack(String explicitFile) throws IOException {
        JsonNode root;
        if (explicitFile != null) {
            root = MAPPER.readTree(new File(explicitFile));
        } else {
            try (InputStream in = ScanCli.class.getResourceAsStream(DEFAULT_RULE_PACK_RESOURCE)) {
                if (in == null) {
                    throw new IOException("内置默认规则包缺失: " + DEFAULT_RULE_PACK_RESOURCE);
                }
                root = MAPPER.readTree(in);
            }
        }
        if (root == null || !root.isObject()) {
            throw new IOException("规则包必须是 JSON 对象: " + (explicitFile != null ? explicitFile : DEFAULT_RULE_PACK_RESOURCE));
        }
        JsonNode pack = root.has("rulePack") && root.get("rulePack").isObject() ? root.get("rulePack") : root;
        if (!pack.has("rules") || !pack.get("rules").isArray()) {
            throw new IOException("规则包缺少 rules 数组（期望 java-deep-rule-pack/v1 结构）");
        }
        return (Map<String, Object>) MAPPER.convertValue(pack, Map.class);
    }

    private void printSeveritySummary(List<Object> findings) {
        if (findings == null || findings.isEmpty()) {
            return;
        }
        Map<String, Integer> bySeverity = new java.util.LinkedHashMap<String, Integer>();
        for (Object raw : findings) {
            String severity = raw instanceof Map ? String.valueOf(((Map<?, ?>) raw).get("severity")) : "UNKNOWN";
            Integer count = bySeverity.get(severity);
            bySeverity.put(severity, count == null ? 1 : count + 1);
        }
        StringBuilder sb = new StringBuilder("严重度分布:");
        for (Map.Entry<String, Integer> entry : bySeverity.entrySet()) {
            sb.append(' ').append(entry.getKey()).append('=').append(entry.getValue());
        }
        out.println(sb.toString());
    }

    private String valueOf(String[] args, int index, String option) {
        if (index >= args.length) {
            err.println("参数 " + option + " 缺少取值");
            printUsage(err);
            System.exit(2);
        }
        return args[index];
    }

    private void printUsage(PrintStream stream) {
        stream.println();
        stream.println("用法: java -jar java-analysis-worker-<version>.jar --cli --source <目录或压缩包> [选项]");
        stream.println();
        stream.println("选项:");
        stream.println("  --source <path>    待扫描的 Java 源码目录或 jar/war/zip 制品（必填）");
        stream.println("  --rulepack <file>  自定义规则包 JSON（java-deep-rule-pack/v1）；缺省使用内置默认规则包");
        stream.println("  --out <prefix>     报告输出前缀（缺省 scan-report，生成 <prefix>.json 与 <prefix>.md）");
        stream.println("  --format <fmt>     报告格式 json | md | both（缺省 both）");
        stream.println("  --help             显示本帮助");
        stream.println();
        stream.println("退出码: 0 = 无发现, 1 = 存在发现, 2 = 参数或执行错误");
    }
}
