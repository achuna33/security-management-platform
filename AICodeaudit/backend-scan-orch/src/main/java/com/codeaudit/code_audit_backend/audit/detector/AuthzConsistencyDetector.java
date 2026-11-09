package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * TODO-212/PR-D（TODO-216）：跨入口鉴权一致性检测器（同控制器粒度，deterministic-consistency/1）。
 *
 * <p>缺口背景（方案 G3 后半 + G7）：「同资源不同入口鉴权标注不一致」是最有价值的确定性
 * 越权信号（GET /orders/{id} 有 @PreAuthorize 而 DELETE 没有），此前只能靠 LLM 巡检自己撞见。
 * 本检测器按方法块注解做确定性比对，命中即产 CANDIDATE finding 走 SAST 通道
 * （discovery_source=SAST），由主轨道控制范式复核（PR-A 工具面 + PR-C 覆盖事实已就位）。</p>
 *
 * <p>三类不一致模式（方案 §4.4）：</p>
 * <ol>
 *   <li>写操作无鉴权注解而同控制器读操作有（写面暴露 = 垂直越权高危形态）；</li>
 *   <li>同路由前缀下一入口有角色限定注解另一入口无（同资源鉴权口径分裂）；</li>
 *   <li>{@code @PermitAll} 入口与同控制器强鉴权入口并置（显式放行与强保护同域）。</li>
 * </ol>
 *
 * <p>保守纪律：类级注解（类上 @PreAuthorize/@Secured 等）视为覆盖全部方法——全类统一防护
 * 不产候选；非控制器文件/映射入口 &lt; 2 的文件跳过；{@link #setEnabled} 默认 false
 * （零漂移灰度，开关由 Spring 配置 {@code ai.audit.authz-consistency-detector.enabled} 接线）。</p>
 */
public class AuthzConsistencyDetector implements SecurityIssueDetector {

    private static final String SLINK = "java-authz-consistency";

    /** 方法/类级鉴权注解（角色限定类）。 */
    private static final Pattern AUTHZ_ANNOTATION = Pattern.compile(
            "@PreAuthorize\\s*\\(([^)]*)\\)"
                    + "|@Secured\\s*\\(([^)]*)\\)"
                    + "|@RolesAllowed\\s*\\(([^)]*)\\)"
                    + "|@SaCheckPermission\\s*\\(([^)]*)\\)"
                    + "|@SaCheckRole\\s*\\(([^)]*)\\)"
                    + "|@RequiresPermissions\\s*\\(([^)]*)\\)");

    /** 显式放行注解。 */
    private static final Pattern PERMIT_ALL = Pattern.compile("@PermitAll\\b");

    private static final Pattern CONTROLLER_HINT = Pattern.compile(
            "@(?:Rest)?Controller\\b|@Path\\b|@WebServlet\\b|@Mapping\\s*\\(");

    /** HTTP 动词（Spring/JAX-RS 注解形态）。 */
    private static final Pattern VERB_MAPPING = Pattern.compile(
            "@(Get|Post|Put|Delete|Patch)Mapping|@(GET|POST|PUT|DELETE|PATCH)\\b");

    private static final Pattern WRITE_METHOD_NAME = Pattern.compile(
            "^(?:save|create|add|update|delete|remove|put|post|insert|batch\\w+|do\\w*Delete|do\\w*Update)\\w*$",
            Pattern.CASE_INSENSITIVE);

    /** 灰度开关（默认 false=恒空结果；由配置组件翻转，检测器列表静态注册无法直接注入）。 */
    private static volatile boolean enabled = false;

    public static void setEnabled(boolean value) {
        enabled = value;
    }

    public static boolean isEnabled() {
        return enabled;
    }

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        if (!enabled || code == null || code.isEmpty() || !isJava(language, filePath)) {
            return new ArrayList<VulnerabilityDTO>();
        }
        if (!CONTROLLER_HINT.matcher(code).find()) {
            return new ArrayList<VulnerabilityDTO>();
        }
        List<JavaWebAccessControlDetector.MethodBlock> methods =
                JavaWebAccessControlDetector.splitMethods(code);
        // 类级注解（首个方法块之前的注解行归属类声明；splitMethods 的 pending 机制下类注解
        // 会挂在首个方法上——改为直接扫文件头：类声明行之前的注解段）
        String classAnnotations = headAnnotationsBeforeClass(code);
        boolean classLevelAuthz = findAuthz(classAnnotations) != null;

        List<Entry> entries = new ArrayList<Entry>();
        for (JavaWebAccessControlDetector.MethodBlock block : methods) {
            if (block.mappingValue().isEmpty() && !hasVerb(block.annotations)) {
                continue;
            }
            boolean permitAll = PERMIT_ALL.matcher(block.annotations).find();
            Match authz = findAuthz(block.annotations);
            String verb = verbOf(block.annotations, block.name);
            entries.add(new Entry(block.name, block.signatureLine, verb,
                    block.mappingValue(), classLevelAuthz, permitAll, authz));
        }
        if (entries.size() < 2) {
            return new ArrayList<VulnerabilityDTO>();
        }

        List<VulnerabilityDTO> out = new ArrayList<VulnerabilityDTO>();
        Set<String> fingerprints = new HashSet<String>();
        Set<String> claimed = new HashSet<String>(); // 单入口至多一模式：P1 > P2 > P3（防重复候选噪声）

        // 模式一：写无注解而同控制器读有注解（@PermitAll 不算「无注解」——显式放行归 P3）
        for (Entry write : entries) {
            if (write.annotated() || write.permitAll || !write.isWrite() || claimed.contains(write.name)) {
                continue;
            }
            for (Entry read : entries) {
                if (read != write && read.annotated() && !read.isWrite()) {
                    claimed.add(write.name);
                    addFinding(out, fingerprints, filePath, write, "AUTH_BYPASS", "high",
                            "同控制器鉴权不一致（写面暴露）：读入口 " + read.name + " 有鉴权注解 "
                                    + read.authzLabel() + "，而写入口 " + write.name
                                    + "（" + write.verb + " " + localRoute(write.route)
                                    + "）无任何鉴权注解——写操作的权限口径弱于读操作，"
                                    + "低权限用户可能直接调用写入口（垂直越权候选，需 Agent 复核拦截器层兜底）",
                            "为写入口补齐与读入口同等的鉴权注解，或确认拦截器层对写路由有等效覆盖",
                            "write-unannotated-vs-read-annotated");
                    break;
                }
            }
        }

        // 模式二：同路由前缀下角色限定注解与无注解并置
        for (Entry bare : entries) {
            if (bare.annotated() || bare.permitAll || claimed.contains(bare.name)) {
                continue;
            }
            for (Entry guarded : entries) {
                if (guarded != bare && guarded.annotated() && !guarded.permitAll
                        && sameResourcePrefix(bare.route, guarded.route)) {
                    claimed.add(bare.name);
                    addFinding(out, fingerprints, filePath, bare, "AUTH_BYPASS", "medium",
                            "同路由前缀鉴权口径分裂：" + guarded.verb + " " + localRoute(guarded.route) + " 有 "
                                    + guarded.authzLabel() + "，而 " + bare.verb + " " + localRoute(bare.route)
                                    + " 无鉴权注解——同资源不同操作的保护强度不一致（对照即证据）",
                            "统一同资源前缀下全部入口的鉴权口径",
                            "prefix-inconsistent");
                    break;
                }
            }
        }

        // 模式三：@PermitAll 与强鉴权并置
        for (Entry permit : entries) {
            if (!permit.permitAll || claimed.contains(permit.name)) {
                continue;
            }
            for (Entry guarded : entries) {
                if (guarded != permit && guarded.annotated()) {
                    claimed.add(permit.name);
                    addFinding(out, fingerprints, filePath, permit, "AUTH_BYPASS", "medium",
                            "显式放行与强鉴权并置：" + permit.verb + " " + localRoute(permit.route)
                                    + " 标注 @PermitAll，而同控制器 " + guarded.verb + " "
                                    + localRoute(guarded.route) + " 有 " + guarded.authzLabel()
                                    + "——放行入口是否应与保护入口同域需人工确认（匿名可达面）",
                            "核对 @PermitAll 入口是否确应匿名可达；误标的补齐鉴权注解",
                            "permitall-mixed");
                    break;
                }
            }
        }
        return out;
    }

    /** 方法局部路由：mappingValue 可能并入了类级 @RequestMapping 前缀（首个方法的注解块
     *  会挂上类注解），取最后一个空格分隔的 token 即方法自身路径。 */
    private static String localRoute(String route) {
        if (route == null) {
            return "(方法名路由)";
        }
        int lastSpace = route.lastIndexOf(' ');
        return lastSpace >= 0 && lastSpace + 1 < route.length() ? route.substring(lastSpace + 1) : route;
    }

    // ── 内部结构 ──

    private static final class Entry {
        final String name;
        final int line;
        final String verb;
        final String route;
        final boolean classLevelAuthz;
        final boolean permitAll;
        final Match authz;

        Entry(String name, int line, String verb, String route,
              boolean classLevelAuthz, boolean permitAll, Match authz) {
            this.name = name;
            this.line = line;
            this.verb = verb != null ? verb : "??";
            this.route = route != null && !route.trim().isEmpty() ? route.trim() : "(方法名路由)";
            this.classLevelAuthz = classLevelAuthz;
            this.permitAll = permitAll;
            this.authz = authz;
        }

        boolean annotated() {
            return classLevelAuthz || authz != null;
        }

        boolean isWrite() {
            return "POST".equals(verb) || "PUT".equals(verb) || "DELETE".equals(verb)
                    || "PATCH".equals(verb) || WRITE_METHOD_NAME.matcher(name).matches();
        }

        String authzLabel() {
            return authz != null ? authz.label : "（类级注解）";
        }
    }

    private static final class Match {
        final String label;

        Match(String label) {
            this.label = label;
        }
    }

    private static Match findAuthz(String annotations) {
        if (annotations == null || annotations.isEmpty()) {
            return null;
        }
        Matcher m = AUTHZ_ANNOTATION.matcher(annotations);
        if (m.find()) {
            String raw = m.group(0);
            return new Match(raw.length() > 120 ? raw.substring(0, 120) + "…" : raw);
        }
        return null;
    }

    /** 类声明之前的注解段（类级注解归属）。 */
    private static String headAnnotationsBeforeClass(String code) {
        int classIdx = indexOfClassDeclaration(code);
        String head = classIdx > 0 ? code.substring(0, classIdx) : "";
        return head.length() > 4000 ? head.substring(head.length() - 4000) : head;
    }

    private static int indexOfClassDeclaration(String code) {
        Matcher m = Pattern.compile("(?:public\\s+)?class\\s+\\w+").matcher(code);
        return m.find() ? m.start() : -1;
    }

    private static boolean hasVerb(String annotations) {
        return annotations != null && VERB_MAPPING.matcher(annotations).find();
    }

    private static String verbOf(String annotations, String methodName) {
        if (annotations != null) {
            Matcher m = VERB_MAPPING.matcher(annotations);
            if (m.find()) {
                return m.group(1) != null ? m.group(1).toUpperCase(Locale.ROOT)
                        : m.group(2).toUpperCase(Locale.ROOT);
            }
        }
        return WRITE_METHOD_NAME.matcher(methodName != null ? methodName : "").matches() ? "POST" : "GET";
    }

    /** 同资源前缀：首路径段一致（/orders/{id} 与 /orders → orders；用方法局部路由防类前缀污染）。 */
    static boolean sameResourcePrefix(String routeA, String routeB) {
        String a = firstSegment(localRoute(routeA));
        String b = firstSegment(localRoute(routeB));
        return !a.isEmpty() && a.equals(b);
    }

    private static String firstSegment(String route) {
        if (route == null) {
            return "";
        }
        String r = route.trim();
        if (!r.startsWith("/")) {
            r = "/" + r;
        }
        int second = r.indexOf('/', 1);
        String seg = second > 0 ? r.substring(1, second) : r.substring(1);
        return seg.isEmpty() || "{".equals(seg.substring(0, 1)) ? "" : seg;
    }

    private void addFinding(List<VulnerabilityDTO> out, Set<String> fingerprints, String filePath,
                            Entry entry, String type, String severity, String description,
                            String recommendation, String pattern) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + entry.name + "|" + type
                + "|" + pattern;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO finding = new VulnerabilityDTO();
        finding.setType(type);
        finding.setSeverity(severity);
        finding.setDescription("[authz-consistency/" + pattern + "] " + description);
        finding.setRecommendation(recommendation);
        finding.setStatus("open");
        finding.setDetectedTime(LocalDateTime.now());
        finding.setFile(filePath);
        finding.setLine(String.valueOf(entry.line));
        finding.setMethodName(entry.name != null ? entry.name : "");
        finding.setHit(Boolean.TRUE);
        finding.setSlink(SLINK);
        out.add(finding);
    }

    private static boolean isJava(String language, String filePath) {
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        return "java".equals(normalizedLanguage)
                || normalizedPath.endsWith(".java") || normalizedPath.endsWith(".class");
    }
}
