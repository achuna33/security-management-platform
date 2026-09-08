package com.codeaudit.code_audit_backend.analysis.rule;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Go 高精度引擎内置检测器规则目录。
 *
 * <p>内置规则键（pattern）与 worker 的精确键门控（builtinRuleCodes）保持一致，
 * 是后端判断 Go 规则属于"内置检测器模式"还是"自定义污点规则模式"的唯一依据。</p>
 */
public final class GoDeepRuleCatalog {

    private static final List<Definition> DEFINITIONS = buildDefinitions();
    private static final Map<String, Definition> BY_PATTERN = buildByPattern();
    private static final Map<String, Definition> BY_TYPE = buildByType();

    private GoDeepRuleCatalog() {
    }

    public static List<Definition> definitions() {
        return DEFINITIONS;
    }

    public static Definition findByPattern(String pattern) {
        if (pattern == null) {
            return null;
        }
        return BY_PATTERN.get(pattern.trim());
    }

    public static Definition findByRuleType(String ruleType) {
        if (ruleType == null) {
            return null;
        }
        return BY_TYPE.get(ruleType.trim());
    }

    public static boolean isBuiltinPattern(String pattern) {
        return findByPattern(pattern) != null;
    }

    /**
     * 内置污点检测器（sql/command/path/ssrf/xss/open-redirect）的引擎默认 Sink 正则；
     * 模式类检测器（TLS/硬编码/弱加密/弱随机/JWT/鉴权绕过/unsafe/竞态/goroutine 泄漏/
     * CSRF/反序列化/信息泄露/模板注入/IDOR）基于 AST 结构匹配，无默认 Sink，返回空列表。
     * 规则包组装（GoDeepRulePackService）与管理列表展示共用此处的唯一定义。
     */
    public static List<String> defaultSinkPatterns(String key, String ruleType) {
        String normalized = ((key == null ? "" : key) + " " + (ruleType == null ? "" : ruleType)).toLowerCase();
        List<String> patterns = new ArrayList<String>();
        if (normalized.contains("sql")) {
            // 注意：不要加入未锚定接收者的 \.(Query|Exec…)\s*\( 形态——它会对整个调用
            // 表达式文本做匹配，误命中实参里嵌套的 r.URL.Query() 等非 SQL 调用
            // （07_race_condition 的 fmt.Sscanf(r.URL.Query().Get(…)) 曾被误判为 SQL 注入）。
            // 泛化的 Query/Exec 名称匹配由 worker 内建接收者类型判定兜底（*sql.DB 等）。
            patterns.add("(?s)\\b(db|tx|conn)\\.(Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext)\\s*\\(");
        } else if (normalized.contains("command")) {
            patterns.add("\\bexec\\.(Command|CommandContext)\\s*\\(");
        } else if (normalized.contains("path")) {
            patterns.add("\\bos\\.(ReadFile|WriteFile|Open|OpenFile|Create|Stat|Lstat)\\s*\\(");
            patterns.add("\\bhttp\\.ServeFile\\s*\\(");
        } else if (normalized.contains("ssrf")) {
            patterns.add("\\bhttp\\.(Get|Post|PostForm|NewRequest|NewRequestWithContext)\\s*\\(");
            patterns.add("\\bclient\\.Do\\s*\\(");
        } else if (normalized.contains("xss")) {
            patterns.add("\\bfmt\\.(Fprintf|Fprint|Fprintln)\\s*\\(");
        } else if (normalized.contains("redirect")) {
            patterns.add("\\bhttp\\.Redirect\\s*\\(");
        }
        return Collections.unmodifiableList(patterns);
    }

    /**
     * 内置规则键提示，用于校验错误信息。
     */
    public static String builtinPatternHint() {
        StringBuilder hint = new StringBuilder();
        for (Definition definition : DEFINITIONS) {
            if (hint.length() > 0) {
                hint.append(", ");
            }
            hint.append(definition.getPattern());
        }
        return hint.toString();
    }

    private static List<Definition> buildDefinitions() {
        List<Definition> definitions = new ArrayList<Definition>();
        definitions.add(new Definition("Go SQL注入检测", "SQL_INJECTION", "CRITICAL", "go-sql-injection",
                "检测用户输入拼接进入 database/sql Query/Exec 的 SQL 注入风险"));
        definitions.add(new Definition("Go 命令注入检测", "COMMAND_INJECTION", "CRITICAL", "go-command-injection",
                "检测用户输入进入 os/exec 命令或 shell -c 的命令注入风险"));
        definitions.add(new Definition("Go 路径遍历检测", "PATH_TRAVERSAL", "HIGH", "go-path-traversal",
                "检测用户输入进入 os.ReadFile/Open/Stat 或 http.ServeFile 的路径遍历风险"));
        definitions.add(new Definition("Go SSRF检测", "SSRF", "HIGH", "go-ssrf",
                "检测 HTTP 输入进入服务端出站请求 URL 的 SSRF 风险"));
        definitions.add(new Definition("Go 反射型XSS检测", "XSS", "HIGH", "go-xss",
                "检测用户输入未转义直接写入 fmt.Fprintf/Fprint/Fprintln HTML 响应的反射型 XSS 风险"));
        definitions.add(new Definition("Go 开放重定向检测", "OPEN_REDIRECT", "MEDIUM", "go-open-redirect",
                "检测用户输入直接进入 http.Redirect 跳转目标的开放重定向风险"));
        definitions.add(new Definition("Go 不安全TLS配置", "INSECURE_TLS_CONFIG", "HIGH", "go-insecure-tls",
                "检测 tls.Config.InsecureSkipVerify=true 导致的证书校验绕过风险"));
        definitions.add(new Definition("Go 硬编码凭证检测", "HARDCODED_CREDENTIALS", "HIGH", "go-hardcoded-credential",
                "检测 Go 源码中的硬编码口令、令牌、密钥和典型云访问密钥"));
        definitions.add(new Definition("Go 弱加密检测", "INSECURE_ENCRYPTION", "MEDIUM", "go-weak-crypto",
                "检测 MD5、SHA-1、DES、RC4 等弱加密或弱哈希使用"));
        definitions.add(new Definition("Go 弱随机数检测", "WEAK_RANDOMNESS", "HIGH", "go-weak-random",
                "检测 math/rand 被用于 token、session、nonce 等安全敏感值"));
        definitions.add(new Definition("Go JWT鉴权绕过检测", "JWT_AUTH_BYPASS", "HIGH", "go-jwt-auth-bypass",
                "检测 JWT 解析缺少签名算法白名单或显式接受 none 签名算法"));
        definitions.add(new Definition("Go 鉴权中间件绕过检测", "AUTH_BYPASS", "HIGH", "go-auth-middleware-bypass",
                "检测认证失败后写入 401/403 响应但仍继续执行后续 handler 的风险"));
        definitions.add(new Definition("Go unsafe滥用检测", "UNSAFE_USAGE", "MEDIUM", "go-unsafe-usage",
                "检测 unsafe.Pointer/String/Slice 等绕过类型系统的内存安全风险"));
        definitions.add(new Definition("Go 竞态条件检测", "RACE_CONDITION", "MEDIUM", "go-race-condition",
                "检测并发上下文中包级变量 read-modify-write 无锁的丢失更新风险"));
        definitions.add(new Definition("Go goroutine泄漏检测", "RESOURCE_LEAK", "MEDIUM", "go-goroutine-leak",
                "检测 goroutine 阻塞在无取消出口的裸 channel 接收上导致的资源泄漏"));
        definitions.add(new Definition("Go CSRF检测", "CSRF", "HIGH", "go-csrf",
                "检测 Cookie 会话认证的状态变更请求缺少 CSRF Token 或 SameSite/Origin 校验"));
        definitions.add(new Definition("Go 不安全反序列化检测", "UNSAFE_DESERIALIZATION", "HIGH", "go-insecure-deserialization",
                "检测不受信数据进入 gob 等危险格式反序列化的风险"));
        definitions.add(new Definition("Go 信息泄露检测", "INFORMATION_LEAK", "MEDIUM", "go-information-leak",
                "检测错误详情、环境变量、panic 堆栈等敏感信息返回给客户端的风险"));
        definitions.add(new Definition("Go 模板注入检测", "TEMPLATE_INJECTION", "HIGH", "go-template-injection",
                "检测用户输入拼接进 text/html template.Parse 模板串的注入风险"));
        definitions.add(new Definition("Go IDOR越权检测", "IDOR", "HIGH", "go-idor",
                "检测用户可控对象标识未做归属校验即返回敏感数据的越权风险"));
        return Collections.unmodifiableList(definitions);
    }

    private static Map<String, Definition> buildByPattern() {
        Map<String, Definition> result = new LinkedHashMap<String, Definition>();
        for (Definition definition : DEFINITIONS) {
            result.put(definition.getPattern(), definition);
        }
        return Collections.unmodifiableMap(result);
    }

    private static Map<String, Definition> buildByType() {
        Map<String, Definition> result = new LinkedHashMap<String, Definition>();
        for (Definition definition : DEFINITIONS) {
            result.put(definition.getRuleType(), definition);
        }
        return Collections.unmodifiableMap(result);
    }

    public static final class Definition {
        private final String ruleName;
        private final String ruleType;
        private final String severity;
        private final String pattern;
        private final String description;

        private Definition(String ruleName, String ruleType, String severity, String pattern, String description) {
            this.ruleName = ruleName;
            this.ruleType = ruleType;
            this.severity = severity;
            this.pattern = pattern;
            this.description = description;
        }

        public String getRuleName() {
            return ruleName;
        }

        public String getRuleType() {
            return ruleType;
        }

        public String getSeverity() {
            return severity;
        }

        public String getPattern() {
            return pattern;
        }

        public String getDescription() {
            return description;
        }
    }
}
