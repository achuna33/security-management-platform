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
 * Java Web 入口访问控制语义检测器（文本级，TODO-175 由 Spring 泛化为多框架）。
 *
 * <p>背景：内置 SAST 主路径 = 调用图 sink 匹配 + 污点传播，只能发现
 * 「不可信数据流入危险 API」类漏洞。越权 / 未授权 / IDOR / 敏感数据返回 /
 * 会话固定 / 明文口令比较这类「缺失某种安全控制」的漏洞没有 sink 可言，
 * 台账对比中全部漏报。本检测器按方法块做保守的语义模式匹配补齐该类盲区，
 * 每条规则都要求「命中正向信号且缺失反向（防护）信号」以压低误报。</p>
 *
 * <p>入口形态（TODO-175 泛化）：Spring MVC/WebFlux 控制器（@Controller/@RestController + *Mapping）、
 * Servlet 3.0 注解（@WebServlet）、JAX-RS 资源（@Path + HTTP 动词注解）、
 * HttpServlet 子类与 Struts2 动作（extends ActionSupport）。规则 slug 沿用
 * {@code java-spring-access-control}，保持既有台账指纹与去重连续性。</p>
 *
 * <p>覆盖模式（对应漏洞台账一）：
 * <ol>
 *   <li>AUTH_BYPASS —— 仅凭请求参数 role=admin 授予管理员视图（角色参数信任）；</li>
 *   <li>AUTH_BYPASS —— admin 命名的入口方法无任何鉴权信号（缺失功能级访问控制）；</li>
 *   <li>IDOR —— 按外部可控对象 ID 直取数据并直接返回，无属主/权限校验信号；</li>
 *   <li>SENSITIVE_DATA_EXPOSURE —— 控制器全量返回用户实体/集合（含口令哈希字段）；</li>
 *   <li>SESSION_FIXATION —— 登录入口 setAttribute 即登录，未重建会话 ID；</li>
 *   <li>WEAK_PASSWORD —— 明文口令直接 equals 比较（无 BCrypt/摘要参与）；</li>
 *   <li>INFORMATION_LEAK —— catch 分支把 e.getMessage() 原样回显客户端。</li>
 * </ol>
 */
public class JavaWebAccessControlDetector implements SecurityIssueDetector {

    private static final String SLINK = "java-spring-access-control";

    /** Web 入口类信号：Spring/Solon 控制器、@WebServlet、JAX-RS @Path 资源、HttpServlet/ActionSupport/
     * JFinal Controller/Netty 入站处理器子类、Vert.x 路由上下文（J04-1 泛化）。 */
    private static final Pattern CONTROLLER_PATTERN = Pattern.compile(
            "@(?:Rest)?Controller\\b"
                    + "|@WebServlet\\b"
                    + "|@Path\\b"
                    + "|@Mapping\\s*\\("
                    + "|extends\\s+\\w*HttpServlet\\b"
                    + "|extends\\s+\\w*ActionSupport\\b"
                    + "|extends\\s+\\w*SimpleChannelInboundHandler\\b"
                    + "|extends\\s+Controller\\b"
                    + "|implements\\s+Servlet\\b"
                    + "|RoutingContext"
    );
    /** 控制器方法签名（public 修饰，含注解参数行的下一行）。参数组贪心到最后一个右括号，
     * 以容忍 @PathParam("id")/@RequestParam(value="x") 等带值注解中的括号（TODO-175）。 */
    private static final Pattern METHOD_SIGNATURE = Pattern.compile(
            "^\\s*(?:public|protected)\\s+([\\w$<>\\[\\],.]+)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\((.*)\\)\\s*(?:throws[\\w\\s,.]+)?\\{"
    );
    /**
     * 入口路由注解的取值模式（admin 命名/登录入口提示用）：
     * Spring *Mapping、JAX-RS 动词注解与 @Path、@WebServlet 的注解实参原文。
     */
    private static final Pattern[] MAPPING_VALUE_PATTERNS = new Pattern[]{
            Pattern.compile("@(?:Get|Post|Put|Delete|Patch|Request)Mapping\\s*\\(([^)]*)\\)"),
            Pattern.compile("@(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\s*(?:\\(\\s*\"([^\"]*)\"\\s*\\))?"),
            Pattern.compile("@Path\\s*\\(\\s*\"([^\"]*)\"\\s*\\)"),
            Pattern.compile("@WebServlet\\s*\\(([^)]*)\\)"),
            // Solon 路由（J04-1；MapStruct @Mapping 无字面量首参时取空串，不影响判定）
            Pattern.compile("@Mapping\\s*\\(\\s*\"([^\"]*)\"")
    };
    /** 路径变量注入：Spring @PathVariable 与 JAX-RS @PathParam（TODO-175 泛化）。 */
    private static final Pattern PATH_VARIABLE = Pattern.compile(
            "@PathVariable\\s+(?:[\\w$<>\\[\\],.\\s]+?\\s+)?([A-Za-z_$][A-Za-z0-9_$]*)"
                    + "|@PathParam\\s*(?:\\([^)]*\\))?\\s+(?:final\\s+)?[\\w$<>\\[\\],.\\s]+?\\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    );
    /** 请求参数注入形态：Spring @RequestParam 与 JAX-RS @QueryParam/@FormParam（TODO-175 泛化）。 */
    private static final Pattern REQUEST_PARAM = Pattern.compile(
            "@RequestParam\\s*(?:\\([^)]*\\))?\\s+(?:final\\s+)?[\\w$<>\\[\\],.\\s]+?\\s+([A-Za-z_$][A-Za-z0-9_$]*)"
                    + "|@(?:QueryParam|FormParam)\\s*(?:\\([^)]*\\))?\\s+(?:final\\s+)?[\\w$<>\\[\\],.\\s]+?\\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    );
    /** 鉴权/属主校验信号：方法体或注解出现即认为存在访问控制痕迹。 */
    private static final Pattern AUTHZ_SIGNAL = Pattern.compile(
            "(?:@PreAuthorize|@Secured|@RolesAllowed|Principal|SecurityContext|"
                    + "getAttribute\\s*\\(|isAuthenticated|hasRole|checkPermission|"
                    + "verifyOwnership|validatePermission|getCurrentUser)"
    );
    private static final Pattern STRONG_PASSWORD_SIGNAL = Pattern.compile(
            "(?:BCrypt|PasswordEncoder|MessageDigest|PBKDF2|SCrypt|Argon2|DigestUtils)"
    );
    /** 管理员字面量比较：role.equals("admin") / "admin".equals(role)。 */
    private static final Pattern ADMIN_LITERAL_COMPARE = Pattern.compile(
            "(?:([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*equals\\s*\\(\\s*\"(?:admin|administrator|root|superadmin|superuser)\"\\s*\\)"
                    + "|\"(?:admin|administrator|root|superadmin|superuser)\"\\s*\\.\\s*equals\\s*\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\))",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SESSION_LOGIN_HINT = Pattern.compile(
            "(?i)(?:login|signin|sign-in|doLogin|authenticate)"
    );
    private static final Pattern SESSION_SET_ATTRIBUTE = Pattern.compile(
            "\\.setAttribute\\s*\\("
    );
    private static final Pattern SESSION_RENEWAL = Pattern.compile(
            "(?:\\.invalidate\\s*\\(|changeSessionId\\s*\\(|\\.isNew\\s*\\()"
    );
    /** 按外部 ID 直取对象：xxx.getById(id) / findById(id) / getUserById(id)。 */
    private static final Pattern BY_ID_FETCH = Pattern.compile(
            "\\b[A-Za-z_$][A-Za-z0-9_$]*\\.(?:get|find|query|load|select)?[A-Za-z0-9_$]*ById\\s*\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)"
    );
    /** 全量返回用户集合：return xxxService.getAllUsers()/findAll()/list()。 */
    private static final Pattern RETURN_ALL_USERS = Pattern.compile(
            "return\\s+[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*(getAllUsers|findAllUsers|listUsers|getUsers|findAll|getAll)\\s*\\("
    );
    /** 错误信息回显：return "..." + e.getMessage()。 */
    private static final Pattern RETURN_EXCEPTION_MESSAGE = Pattern.compile(
            "return\\s+[^;]*\\b[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*getMessage\\s*\\(\\s*\\)"
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!isJava(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }
        if (!CONTROLLER_PATTERN.matcher(code).find()) {
            return vulnerabilities;
        }
        // 错误信息回显为行级规则，与方法块无关
        collectExceptionMessageLeaks(code, filePath, vulnerabilities);

        Set<String> fingerprints = new HashSet<String>();
        for (MethodBlock method : splitMethods(code)) {
            detectRoleParamTrust(method, filePath, fingerprints, vulnerabilities);
            detectUnprotectedAdminEntry(method, filePath, fingerprints, vulnerabilities);
            detectIdor(method, filePath, fingerprints, vulnerabilities);
            detectSensitiveDataExposure(method, filePath, fingerprints, vulnerabilities);
            detectSessionFixation(method, filePath, fingerprints, vulnerabilities);
            detectPlaintextPasswordCompare(method, filePath, fingerprints, vulnerabilities);
        }
        return vulnerabilities;
    }

    /** 仅凭请求参数与 admin 字面量比较即放行 → 角色参数信任。 */
    private void detectRoleParamTrust(MethodBlock method, String filePath,
                                      Set<String> fingerprints, List<VulnerabilityDTO> out) {
        Matcher compare = ADMIN_LITERAL_COMPARE.matcher(method.body);
        while (compare.find()) {
            String roleVar = compare.group(1) != null ? compare.group(1) : compare.group(2);
            if (roleVar == null || !method.isRequestParam(roleVar)) {
                continue;
            }
            addFinding(out, fingerprints, filePath, method.signatureLine, method.name, "AUTH_BYPASS", "high",
                    "方法 " + method.name + "：仅凭请求参数 " + roleVar + " 与管理员字面量比较即授予管理员视图，"
                            + "客户端可任意伪造该参数实现垂直越权",
                    "以服务端会话/令牌中的角色为准做访问控制，不要信任请求参数中的角色值");
            return;
        }
    }

    /** admin 命名的入口无任何鉴权信号 → 缺失功能级访问控制。 */
    private void detectUnprotectedAdminEntry(MethodBlock method, String filePath,
                                             Set<String> fingerprints, List<VulnerabilityDTO> out) {
        boolean adminNamed = method.name.toLowerCase(Locale.ROOT).contains("admin")
                || method.mappingValue().toLowerCase(Locale.ROOT).contains("admin");
        if (!adminNamed || method.hasAuthzSignal()) {
            return;
        }
        addFinding(out, fingerprints, filePath, method.signatureLine, method.name, "AUTH_BYPASS", "medium",
                "管理员入口 " + method.name + "（" + method.mappingValue() + "）方法体内未见任何鉴权/角色校验信号，"
                        + "若未在过滤器/拦截器层统一保护则匿名可达（垂直越权）",
                "在方法或拦截器层校验当前用户角色（@PreAuthorize/SecurityContext），确认全局过滤链覆盖该路径");
    }

    /** 外部可控 ID 直取对象且直接返回，无属主校验信号 → IDOR。 */
    private void detectIdor(MethodBlock method, String filePath,
                            Set<String> fingerprints, List<VulnerabilityDTO> out) {
        if (method.hasAuthzSignal()) {
            return;
        }
        Matcher fetch = BY_ID_FETCH.matcher(method.body);
        while (fetch.find()) {
            String idArg = fetch.group(1);
            if (!method.isExternalIdParam(idArg)) {
                continue;
            }
            addFinding(out, fingerprints, filePath, method.signatureLine, method.name, "IDOR", "medium",
                    "方法 " + method.name + "：直接以外部可控参数 " + idArg + " 检索对象并返回，"
                            + "未见属主/权限校验，遍历 ID 即可越权读取任意用户数据",
                    "校验资源属主与当前会话用户一致，或使用基于主体作用的查询（currentUserId 派生条件）");
            return;
        }
    }

    /** 控制器全量返回用户实体/集合 → 敏感数据泄露（口令哈希等字段随响应外泄）。 */
    private void detectSensitiveDataExposure(MethodBlock method, String filePath,
                                             Set<String> fingerprints, List<VulnerabilityDTO> out) {
        Matcher returns = RETURN_ALL_USERS.matcher(method.body);
        while (returns.find()) {
            boolean userFlavored = returns.group(1).toLowerCase(Locale.ROOT).contains("user")
                    || method.returnType.toLowerCase(Locale.ROOT).contains("user");
            if (!userFlavored) {
                continue;
            }
            addFinding(out, fingerprints, filePath, method.signatureLine, method.name,
                    "SENSITIVE_DATA_EXPOSURE", "medium",
                    "方法 " + method.name + "：全量返回用户实体集合，实体中的口令哈希等敏感字段会随响应外泄",
                    "返回前剥离敏感字段（DTO 投影/JsonIgnore），仅暴露业务必需字段并做分页与权限约束");
            return;
        }
    }

    /** 登录入口 setAttribute 即登录，未重建会话 → 会话固定。 */
    private void detectSessionFixation(MethodBlock method, String filePath,
                                       Set<String> fingerprints, List<VulnerabilityDTO> out) {
        boolean loginFlavored = SESSION_LOGIN_HINT.matcher(method.name).find()
                || SESSION_LOGIN_HINT.matcher(method.mappingValue()).find();
        if (!loginFlavored || !SESSION_SET_ATTRIBUTE.matcher(method.body).find()) {
            return;
        }
        if (SESSION_RENEWAL.matcher(method.body).find()) {
            return;
        }
        addFinding(out, fingerprints, filePath, method.signatureLine, method.name, "SESSION_FIXATION", "medium",
                "登录入口 " + method.name + "：session.setAttribute 即完成登录且未 invalidate/换发会话 ID，"
                        + "登录前预置的会话 ID 被延续使用（会话固定），且方法未见凭证校验",
                "登录成功后调用 session.invalidate() 并重新创建会话（或 request.changeSessionId()），校验凭证后再写入会话状态");
    }

    /** 明文口令直接 equals 比较 → 弱口令存储/时序侧信道。 */
    private void detectPlaintextPasswordCompare(MethodBlock method, String filePath,
                                                Set<String> fingerprints, List<VulnerabilityDTO> out) {
        String passwordVar = method.passwordParamName();
        if (passwordVar == null || STRONG_PASSWORD_SIGNAL.matcher(method.body).find()) {
            return;
        }
        Pattern equalsPassword = Pattern.compile(
                "[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*equals\\s*\\(\\s*" + Pattern.quote(passwordVar) + "\\s*\\)");
        if (!equalsPassword.matcher(method.body).find()) {
            return;
        }
        addFinding(out, fingerprints, filePath, method.signatureLine, method.name, "WEAK_PASSWORD", "medium",
                "方法 " + method.name + "：口令以明文存储并直接 equals 比较（无 BCrypt/摘要），"
                        + "存在拖库即泄露与时序侧信道风险",
                "口令使用 BCrypt/PBKDF2 等自适应哈希存储，校验用 matches() 而非 equals()");
    }

    private void collectExceptionMessageLeaks(String code, String filePath, List<VulnerabilityDTO> out) {
        Set<String> fingerprints = new HashSet<String>();
        String[] lines = code.split("\\r?\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            if (!RETURN_EXCEPTION_MESSAGE.matcher(lines[i] != null ? lines[i] : "").find()) {
                continue;
            }
            VulnerabilityDTO finding = build(
                    "INFORMATION_LEAK", "low",
                    "异常原始消息 e.getMessage() 被拼接进返回值回显客户端，可能泄露堆栈/SQL/内部路径等敏感信息",
                    "返回统一错误码与通用提示，原始异常消息只写服务端日志",
                    filePath, i + 1, "");
            if (fingerprints.add((filePath != null ? filePath : "") + "|" + (i + 1) + "|INFORMATION_LEAK")) {
                out.add(finding);
            }
        }
    }

    private void addFinding(List<VulnerabilityDTO> out,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String type,
                            String severity,
                            String description,
                            String recommendation) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + methodName + "|" + type;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        out.add(build(type, severity, description, recommendation, filePath, lineNumber, methodName));
    }

    private VulnerabilityDTO build(String type, String severity, String description,
                                   String recommendation, String filePath,
                                   int lineNumber, String methodName) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(type);
        vulnerability.setSeverity(severity);
        vulnerability.setDescription(description);
        vulnerability.setRecommendation(recommendation);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerability.setFile(filePath);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setMethodName(methodName != null ? methodName : "");
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setSlink(SLINK);
        return vulnerability;
    }

    private static boolean isJava(String language, String filePath) {
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        return "java".equals(normalizedLanguage)
                || normalizedPath.endsWith(".java") || normalizedPath.endsWith(".class");
    }

    /** 以花括号深度切分控制器类中的方法块（类级深度 1，方法体在深度 ≥2）。 */
    static List<MethodBlock> splitMethods(String code) {
        List<MethodBlock> methods = new ArrayList<MethodBlock>();
        String[] lines = code.split("\\r?\\n", -1);
        int depth = 0;
        MethodBlock current = null;
        StringBuilder pendingAnnotations = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i] != null ? lines[i] : "";
            if (current == null) {
                Matcher signature = METHOD_SIGNATURE.matcher(line);
                if (depth >= 1 && signature.find()) {
                    current = new MethodBlock(
                            signature.group(1), signature.group(2), signature.group(3),
                            pendingAnnotations.toString(), i + 1);
                    pendingAnnotations = new StringBuilder();
                } else if (line.trim().startsWith("@")) {
                    pendingAnnotations.append(line).append('\n');
                }
            } else {
                current.bodyLines.add(line);
                if (line.contains("}")) {
                    current.closeLines.add(i + 1);
                }
            }
            depth += countChar(line, '{') - countChar(line, '}');
            if (current != null && depth <= 1) {
                current.seal();
                methods.add(current);
                current = null;
            }
        }
        return methods;
    }

    private static int countChar(String line, char target) {
        int count = 0;
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == target) {
                count++;
            }
        }
        return count;
    }

    /** 控制器方法块：签名/参数/注解/方法体文本。 */
    static final class MethodBlock {
        final String name;
        final String params;
        final String annotations;
        final int signatureLine;
        final String returnType;
        final List<String> bodyLines = new ArrayList<String>();
        final List<Integer> closeLines = new ArrayList<Integer>();
        private String body = "";

        MethodBlock(String returnType, String name, String params, String annotations, int signatureLine) {
            this.returnType = returnType != null ? returnType : "";
            this.name = name != null ? name : "";
            this.params = params != null ? params : "";
            this.annotations = annotations != null ? annotations : "";
            this.signatureLine = signatureLine;
        }

        void seal() {
            StringBuilder joined = new StringBuilder();
            for (String line : bodyLines) {
                joined.append(line).append('\n');
            }
            this.body = joined.toString();
        }

        String body() {
            return body;
        }

        String mappingValue() {
            StringBuilder joined = new StringBuilder();
            for (Pattern pattern : MAPPING_VALUE_PATTERNS) {
                Matcher mapping = pattern.matcher(annotations);
                if (mapping.find()) {
                    if (joined.length() > 0) {
                        joined.append(' ');
                    }
                    joined.append(mapping.group(1) != null ? mapping.group(1) : "");
                }
            }
            return joined.toString();
        }

        String returnType() {
            return returnType;
        }

        boolean hasAuthzSignal() {
            return AUTHZ_SIGNAL.matcher(body).find() || AUTHZ_SIGNAL.matcher(annotations).find();
        }

        /** 参数名是否为请求参数注入（@RequestParam/@QueryParam/@FormParam，忽略注解属性重命名）。 */
        boolean isRequestParam(String varName) {
            if (varName == null) {
                return false;
            }
            Matcher param = REQUEST_PARAM.matcher(params);
            while (param.find()) {
                if (varName.equals(firstGroup(param))) {
                    return true;
                }
            }
            return false;
        }

        /** 参数是否为外部可控的对象 ID（@PathVariable/@PathParam 或请求参数且名字像 ID）。 */
        boolean isExternalIdParam(String varName) {
            if (varName == null) {
                return false;
            }
            String lower = varName.toLowerCase(Locale.ROOT);
            boolean idLike = lower.equals("id") || lower.endsWith("id") || lower.endsWith("uid");
            if (!idLike) {
                return false;
            }
            Matcher pathVar = PATH_VARIABLE.matcher(params);
            while (pathVar.find()) {
                if (varName.equals(firstGroup(pathVar))) {
                    return true;
                }
            }
            return isRequestParam(varName);
        }

        /** 返回口令类参数名（@RequestParam/@QueryParam String password / pwd 形态）。 */
        String passwordParamName() {
            Matcher param = REQUEST_PARAM.matcher(params);
            while (param.find()) {
                String candidate = firstGroup(param);
                String lower = candidate.toLowerCase(Locale.ROOT);
                if (lower.contains("password") || lower.contains("passwd") || lower.equals("pwd")) {
                    return candidate;
                }
            }
            return null;
        }

        /** 双组择一正则（Spring | JAX-RS 两种形态）的命中组值。 */
        private static String firstGroup(Matcher matcher) {
            String value = matcher.group(1);
            return value != null ? value : matcher.group(2);
        }
    }
}
