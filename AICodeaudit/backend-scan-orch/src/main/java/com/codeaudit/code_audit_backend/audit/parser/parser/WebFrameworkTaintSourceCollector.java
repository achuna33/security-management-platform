package com.codeaudit.code_audit_backend.audit.parser;

import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.WhileStmt;
import com.github.javaparser.ast.stmt.TryStmt;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.stmt.Statement;
import com.github.javaparser.ParseResult;
import lombok.extern.slf4j.Slf4j;

import java.util.*;

/**
 * 从 Spring / Spring Boot / Servlet(Tomcat) 相关 API 与绑定注解中收集「Web 输入」污点源，
 * 变量名 → 类型，供 {@link com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService} 合并进 pollutionSourceMap。
 * <p>
 * 语言级别与工程一致为 <b>Java 8</b>：不使用 {@code var}、{@code String.isBlank}、{@code Optional.isEmpty} 等 Java 9+ API。
 * </p>
 */
@Slf4j
public final class WebFrameworkTaintSourceCollector {

    private WebFrameworkTaintSourceCollector() {
    }

    /**
     * Spring MVC / WebFlux 等：绑定到 HTTP 输入的形参注解简单名。
     */
    private static final Set<String> WEB_BINDING_PARAM_ANNOTATIONS = new HashSet<>(Arrays.asList(
            "RequestParam",
            "PathVariable",
            "RequestBody",
            "ModelAttribute",
            "CookieValue",
            "RequestHeader",
            "RequestPart",
            "MatrixVariable"
    ));

    /**
     * Spring MVC / WebFlux：标识方法本身是 HTTP handler 的注解。
     */
    private static final Set<String> WEB_HANDLER_METHOD_ANNOTATIONS = new HashSet<>(Arrays.asList(
            "RequestMapping",
            "GetMapping",
            "PostMapping",
            "PutMapping",
            "DeleteMapping",
            "PatchMapping"
    ));

    private static final Set<String> SIMPLE_WEB_BINDABLE_TYPES = new HashSet<>(Arrays.asList(
            "String",
            "Integer",
            "Long",
            "Boolean",
            "Double",
            "Float",
            "Short",
            "Byte",
            "Character",
            "BigDecimal",
            "BigInteger",
            "UUID",
            "Date",
            "LocalDate",
            "LocalDateTime",
            "Instant",
            "java.lang.String",
            "java.lang.Integer",
            "java.lang.Long",
            "java.lang.Boolean",
            "java.lang.Double",
            "java.lang.Float",
            "java.lang.Short",
            "java.lang.Byte",
            "java.lang.Character",
            "java.math.BigDecimal",
            "java.math.BigInteger",
            "java.util.UUID",
            "java.util.Date",
            "java.time.LocalDate",
            "java.time.LocalDateTime",
            "java.time.Instant"
    ));

    /**
     * TODO-141：隐式绑定排除类型——这些参数由框架注入/承载上下文，不是用户数据载体，
     * 不随「handler 方法上的无注解 POJO = Spring 数据绑定」规则标污。
     */
    private static final Set<String> IMPLICIT_BINDING_EXCLUDED_TYPES = new HashSet<>(Arrays.asList(
            // Servlet / 请求响应上下文（javax 与 jakarta 同名）
            "HttpServletRequest", "HttpServletRequestWrapper",
            "HttpServletResponse", "HttpServletResponseWrapper",
            "ServletRequest", "ServletRequestWrapper",
            "ServletResponse", "ServletResponseWrapper",
            "MultipartHttpServletRequest", "AsyncContext",
            "HttpSession", "SessionStatus",
            // Spring MVC 上下文与校验结果
            "Model", "ModelMap", "ModelAndView", "BindingResult", "Errors",
            "RedirectAttributes", "FlashMap", "RequestAttributes", "RequestContext",
            "HandlerMethod", "LocaleResolver", "ThemeResolver",
            // 安全主体与 IO 通道
            "Principal", "Authentication", "AuthenticationPrincipal",
            "InputStream", "OutputStream", "Reader", "Writer",
            // 通用承载（绑定无意义）
            "Object", "Class", "Locale", "TimeZone", "ZoneId"
    ));

    /** 解析后的 FQN 前缀级排除（import 表命中时类型为全名形态）。 */
    private static final Set<String> IMPLICIT_BINDING_EXCLUDED_PREFIXES = new HashSet<>(Arrays.asList(
            "javax.servlet.", "jakarta.servlet.",
            "org.springframework.web.", "org.springframework.ui.",
            "org.springframework.validation.", "org.springframework.security.",
            "java.security.", "java.io."
    ));

    /**
     * javax/jakarta Servlet、Spring WebRequest、MultipartFile 等：表示读取客户端/请求体内容的实例方法名。
     */
    private static final Set<String> WEB_INPUT_READ_METHODS = new HashSet<>(Arrays.asList(
            // ServletRequest / HttpServletRequest
            "getParameter",
            "getParameterValues",
            "getParameterMap",
            "getParameterNames",
            "getQueryString",
            "getHeader",
            "getHeaders",
            "getDateHeader",
            "getIntHeader",
            "getInputStream",
            "getReader",
            "getPart",
            "getParts",
            "getCookies",
            // Spring WebRequest / ServletWebRequest
            "getHeaderValues",
            // MultipartFile（文件名；字节流请依赖 @RequestPart MultipartFile 形参污点）
            "getOriginalFilename"
    ));

    /**
     * TODO-138：绑定注解 → Web 输入细档类别（{@link TaintSource.SourceType} 名称）。
     * Header/Cookie 与参数/请求体同为攻击者可控输入面，一等标注。
     */
    private static final Map<String, TaintSource.SourceType> WEB_BINDING_ANNOTATION_CATEGORIES
            = new HashMap<String, TaintSource.SourceType>() {
        {
            put("RequestParam", TaintSource.SourceType.HTTP_PARAMETER);
            put("ModelAttribute", TaintSource.SourceType.HTTP_PARAMETER);
            put("MatrixVariable", TaintSource.SourceType.HTTP_PARAMETER);
            put("PathVariable", TaintSource.SourceType.PATH_VARIABLE);
            put("RequestBody", TaintSource.SourceType.HTTP_BODY);
            put("CookieValue", TaintSource.SourceType.COOKIE);
            put("RequestHeader", TaintSource.SourceType.HTTP_HEADER);
            put("RequestPart", TaintSource.SourceType.FILE_UPLOAD);
        }
    };

    /**
     * TODO-138：Web 读取方法 → 输入细档类别。键集与 {@link #WEB_INPUT_READ_METHODS} 对齐。
     */
    private static final Map<String, TaintSource.SourceType> WEB_READ_METHOD_CATEGORIES
            = new HashMap<String, TaintSource.SourceType>() {
        {
            put("getParameter", TaintSource.SourceType.HTTP_PARAMETER);
            put("getParameterValues", TaintSource.SourceType.HTTP_PARAMETER);
            put("getParameterMap", TaintSource.SourceType.HTTP_PARAMETER);
            put("getParameterNames", TaintSource.SourceType.HTTP_PARAMETER);
            put("getQueryString", TaintSource.SourceType.SERVER_META);
            put("getHeader", TaintSource.SourceType.HTTP_HEADER);
            put("getHeaders", TaintSource.SourceType.HTTP_HEADER);
            put("getDateHeader", TaintSource.SourceType.HTTP_HEADER);
            put("getIntHeader", TaintSource.SourceType.HTTP_HEADER);
            put("getHeaderValues", TaintSource.SourceType.HTTP_HEADER);
            put("getInputStream", TaintSource.SourceType.HTTP_BODY);
            put("getReader", TaintSource.SourceType.HTTP_BODY);
            put("getPart", TaintSource.SourceType.FILE_UPLOAD);
            put("getParts", TaintSource.SourceType.FILE_UPLOAD);
            put("getOriginalFilename", TaintSource.SourceType.FILE_UPLOAD);
            put("getCookies", TaintSource.SourceType.COOKIE);
        }
    };

    public static Map<String, String> collect(CodeParser.MethodInfo method, String fullCode) {
        Map<String, String> out = new LinkedHashMap<>();
        if (fullCode == null || fullCode.trim().isEmpty() || method == null) {
            return out;
        }
        try {
            JavaParser parser = JavaParsers.light();
            ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
                return out;
            }
            return collect(method, parseResult.getResult().get());
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return out;
    }

    /**
     * TODO-138：收集本方法 Web 输入源的细档类别集合（SourceType 名称，出现序）。
     * 与 {@link #collect} 同一识别口径，供 finding 级输入源标记与链证据透出。
     */
    public static Set<String> collectCategories(CodeParser.MethodInfo method, String fullCode) {
        if (fullCode == null || fullCode.trim().isEmpty() || method == null) {
            return Collections.emptySet();
        }
        try {
            JavaParser parser = JavaParsers.light();
            ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
                return Collections.emptySet();
            }
            return collectCategories(method, parseResult.getResult().get());
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return Collections.emptySet();
    }

    /** {@link #collectCategories(CodeParser.MethodInfo, String)} 的已解析上下文重载。 */
    public static Set<String> collectCategories(CodeParser.MethodInfo method, CompilationUnit cu) {
        Map<String, String> categories = new LinkedHashMap<>();
        collectInto(method, cu, new LinkedHashMap<String, String>(), categories);
        return new LinkedHashSet<>(categories.values());
    }

    /** 基于已解析 CompilationUnit 的重载：调用方（分析上下文缓存）一次解析多方复用。 */
    public static Map<String, String> collect(CodeParser.MethodInfo method, CompilationUnit cu) {
        Map<String, String> out = new LinkedHashMap<>();
        if (cu == null || method == null) {
            return out;
        }
        return collectInto(method, cu, out, null);
    }

    /**
     * 统一收集内核：out 为变量名→类型污点表（非空）；categoriesOut 为变量名→细档类别
     * （可空，null 表示调用方不需要细档，跳过记录不产生额外开销语义）。
     */
    private static Map<String, String> collectInto(CodeParser.MethodInfo method, CompilationUnit cu,
            Map<String, String> out, Map<String, String> categoriesOut) {
        if (cu == null || method == null) {
            return out;
        }
        try {
            Optional<MethodDeclaration> mdOpt = findMatchingMethod(cu, method);
            if (!mdOpt.isPresent()) {
                return out;
            }
            MethodDeclaration md = mdOpt.get();
            Map<String, String> importMap = extractImportMap(cu);

            // 构建局部变量类型表（形参 + 方法体内声明），供接收者标记使用
            Map<String, String> localTypes = new HashMap<>();
            for (Parameter p : md.getParameters()) {
                localTypes.put(p.getNameAsString(), resolveType(p.getType().asString(), importMap));
            }

            collectFromAnnotatedParameters(md, importMap, out, categoriesOut);
            collectFromImplicitHandlerParameters(md, importMap, out, categoriesOut);
            if (md.getBody().isPresent()) {
                for (Statement stmt : md.getBody().get().getStatements()) {
                    visitStatement(stmt, out, categoriesOut, localTypes, importMap);
                }
                // 接收者标记：若某方法调用的实参中内联了 Web 读取（如 dao.query(request.getParameter("id"))），
                // 将该调用的接收者对象变量也标记为污点源，防止追踪在「实参→方法」边处断路。
                // 场景：后续跳方法体直接将 Web 读取作为实参传给 Sink，不经过中间变量赋值。
                collectFromInlineWebArgReceivers(md, out, categoriesOut, localTypes);
            }
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return out;
    }

    /**
     * 扫描方法体内所有方法调用：若某个实参是内联的 Web 读取表达式，
     * 将该调用的接收者对象（scope 变量名）加入污点表。
     */
    private static void collectFromInlineWebArgReceivers(MethodDeclaration md,
            Map<String, String> out, Map<String, String> categoriesOut, Map<String, String> localTypes) {
        for (MethodCallExpr mce : md.findAll(MethodCallExpr.class)) {
            String argCategory = null;
            for (Expression arg : mce.getArguments()) {
                if (expressionReadsWebInput(arg)) {
                    argCategory = categoryOfWebRead(arg);
                    break;
                }
            }
            if (argCategory == null) {
                continue;
            }
            String receiverName = resolveReceiverName(mce.getScope().orElse(null));
            if (receiverName != null) {
                String receiverType = localTypes.getOrDefault(receiverName, "java.lang.Object");
                out.put(receiverName, receiverType);
                if (categoriesOut != null) {
                    categoriesOut.putIfAbsent(receiverName, argCategory);
                }
                log.debug("WebFrameworkTaintSourceCollector: 实参内联 Web 读取，标记接收者 receiver={}",
                        receiverName);
            }
        }
    }

    private static Optional<MethodDeclaration> findMatchingMethod(CompilationUnit cu, CodeParser.MethodInfo method) {
        List<MethodDeclaration> candidates = new ArrayList<>();
        for (MethodDeclaration md : cu.findAll(MethodDeclaration.class)) {
            if (!md.getNameAsString().equals(method.getName())) {
                continue;
            }
            if (md.getParameters().size() != method.getParameters().size()) {
                continue;
            }
            candidates.add(md);
        }
        if (candidates.isEmpty()) {
            return Optional.empty();
        }
        if (candidates.size() == 1) {
            return Optional.of(candidates.get(0));
        }
        String sig = method.getSignature() != null ? method.getSignature().replaceAll("\\s+", "") : "";
        for (MethodDeclaration md : candidates) {
            if (sig.isEmpty()) {
                break;
            }
            StringBuilder sb = new StringBuilder();
            sb.append(md.getTypeAsString()).append(" ").append(md.getNameAsString()).append("(");
            for (int i = 0; i < md.getParameters().size(); i++) {
                if (i > 0) {
                    sb.append(",");
                }
                sb.append(md.getParameter(i).getTypeAsString());
            }
            sb.append(")");
            if (sig.contains(sb.toString().replaceAll("\\s+", "")) || methodSignatureLooseMatch(md, method)) {
                return Optional.of(md);
            }
        }
        return Optional.of(candidates.get(0));
    }

    private static boolean methodSignatureLooseMatch(MethodDeclaration md, CodeParser.MethodInfo mi) {
        if (mi.getParameters().size() != md.getParameters().size()) {
            return false;
        }
        for (int i = 0; i < md.getParameters().size(); i++) {
            String ast = md.getParameter(i).getType().asString().split("<")[0].trim();
            String info = mi.getParameters().get(i).getType().split("<")[0].trim();
            String astSimple = ast.contains(".") ? ast.substring(ast.lastIndexOf('.') + 1) : ast;
            String infoSimple = info.contains(".") ? info.substring(info.lastIndexOf('.') + 1) : info;
            if (!astSimple.equals(infoSimple)) {
                return false;
            }
        }
        return true;
    }

    private static Map<String, String> extractImportMap(CompilationUnit cu) {
        Map<String, String> importMap = new HashMap<>();
        for (ImportDeclaration importDecl : cu.getImports()) {
            String importName = importDecl.getNameAsString();
            int lastDot = importName.lastIndexOf('.');
            if (lastDot != -1) {
                importMap.put(importName.substring(lastDot + 1), importName);
            }
        }
        return importMap;
    }

    private static void collectFromAnnotatedParameters(MethodDeclaration md, Map<String, String> importMap,
            Map<String, String> out, Map<String, String> categoriesOut) {
        for (Parameter param : md.getParameters()) {
            for (AnnotationExpr ann : param.getAnnotations()) {
                String simple = simpleName(ann.getNameAsString());
                if (WEB_BINDING_PARAM_ANNOTATIONS.contains(simple)) {
                    String type = resolveType(param.getType().asString(), importMap);
                    out.putIfAbsent(param.getNameAsString(), type);
                    if (categoriesOut != null) {
                        TaintSource.SourceType category = WEB_BINDING_ANNOTATION_CATEGORIES.get(simple);
                        if (category != null) {
                            categoriesOut.putIfAbsent(param.getNameAsString(), category.name());
                        }
                    }
                    break;
                }
            }
        }
    }

    /**
     * 隐式 handler 参数收集（TODO-141 扩展）：
     * <ul>
     *   <li>守卫放宽：方法带 Web handler 注解，<b>或</b> 携带 Servlet 请求/响应型参数——
     *       混淆构建可能剥离方法注解，但 controller 签名几乎必带 HttpServletRequest；</li>
     *   <li>简单类型参数（既有口径）与<b>无注解 POJO 参数</b>（新增）都按 Spring 隐式
     *       数据绑定视作 Web 输入（HTTP_PARAMETER）：表单/查询串直接绑字段，
     *       JSON 体经 Jackson 绑字段。这是「接口收 VO、方法体无 request.getParameter」
     *       场景（如混淆 JmReportDbController 的数据源测试接口）唯一可见的入口信号。</li>
     *   <li>框架注入/上下文型参数（{@link #IMPLICIT_BINDING_EXCLUDED_TYPES}）不标。</li>
     * </ul>
     */
    private static void collectFromImplicitHandlerParameters(MethodDeclaration md,
            Map<String, String> importMap, Map<String, String> out, Map<String, String> categoriesOut) {
        if (!hasAnyAnnotation(md.getAnnotations(), WEB_HANDLER_METHOD_ANNOTATIONS)
                && !hasServletStyleParameter(md, importMap)) {
            return;
        }
        for (Parameter param : md.getParameters()) {
            if (!param.getAnnotations().isEmpty()) {
                continue;
            }
            String type = resolveType(param.getType().asString(), importMap);
            if (isImplicitBindingExcludedType(type)) {
                continue;
            }
            // 简单类型：绑定的是值本身；POJO：绑定的是字段集——都按 HTTP_PARAMETER 记源
            if (isSimpleWebBindableType(type) || !isFrameworkCarrierType(type)) {
                out.putIfAbsent(param.getNameAsString(), type);
                if (categoriesOut != null) {
                    categoriesOut.putIfAbsent(param.getNameAsString(),
                            TaintSource.SourceType.HTTP_PARAMETER.name());
                }
            }
        }
    }

    /** 方法签名携带 Servlet 请求/响应型参数（混淆构建注解剥离后的 controller 信号）。 */
    private static boolean hasServletStyleParameter(MethodDeclaration md, Map<String, String> importMap) {
        for (Parameter param : md.getParameters()) {
            if (isServletRequestStyleType(resolveType(param.getType().asString(), importMap))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isServletRequestStyleType(String resolvedType) {
        if (resolvedType == null || resolvedType.isEmpty()) {
            return false;
        }
        String base = resolvedType.split("<")[0].trim();
        if (base.startsWith("javax.servlet.") || base.startsWith("jakarta.servlet.")) {
            return true;
        }
        return base.endsWith("HttpServletRequest") || base.endsWith("ServletRequest")
                || base.endsWith("HttpServletResponse") || base.endsWith("ServletResponse")
                || base.endsWith("MultipartHttpServletRequest");
    }

    private static boolean isImplicitBindingExcludedType(String resolvedType) {
        if (resolvedType == null || resolvedType.isEmpty()) {
            return true;
        }
        String base = resolvedType.split("<")[0].trim();
        String simple = base.contains(".")
                ? base.substring(base.lastIndexOf('.') + 1) : base;
        if (IMPLICIT_BINDING_EXCLUDED_TYPES.contains(base)
                || IMPLICIT_BINDING_EXCLUDED_TYPES.contains(simple)) {
            return true;
        }
        for (String prefix : IMPLICIT_BINDING_EXCLUDED_PREFIXES) {
            if (base.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    /** 框架自身/通用承载类型（数组、泛型容器、函数式接口等不作隐式绑定源）。 */
    private static boolean isFrameworkCarrierType(String resolvedType) {
        String base = resolvedType == null ? "" : resolvedType.split("<")[0].trim();
        return base.endsWith("[]")
                || base.startsWith("java.")
                || base.startsWith("javax.")
                || base.startsWith("jakarta.")
                || base.startsWith("org.springframework.")
                || base.startsWith("sun.");
    }

    private static boolean hasAnyAnnotation(List<AnnotationExpr> annotations, Set<String> simpleNames) {
        for (AnnotationExpr ann : annotations) {
            if (simpleNames.contains(simpleName(ann.getNameAsString()))) {
                return true;
            }
        }
        return false;
    }

    private static String simpleName(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1) : name;
    }

    private static String resolveType(String rawType, Map<String, String> importMap) {
        String base = rawType.split("<")[0].trim();
        String full = importMap.get(base);
        if (full != null) {
            return rawType.replace(base, full);
        }
        Set<String> javaLang = new HashSet<>(Arrays.asList(
                "String", "Integer", "Long", "Boolean", "Double", "Object", "Class"
        ));
        if (javaLang.contains(base)) {
            return rawType.replace(base, "java.lang." + base);
        }
        return rawType;
    }

    private static boolean isSimpleWebBindableType(String type) {
        if (type == null || type.isEmpty()) {
            return false;
        }
        String base = type.split("<")[0].trim();
        if (SIMPLE_WEB_BINDABLE_TYPES.contains(base)) {
            return true;
        }
        int dot = base.lastIndexOf('.');
        String simple = dot >= 0 ? base.substring(dot + 1) : base;
        return SIMPLE_WEB_BINDABLE_TYPES.contains(simple);
    }

    private static void visitStatement(Statement stmt, Map<String, String> out,
            Map<String, String> categoriesOut, Map<String, String> variableTypes, Map<String, String> importMap) {
        if (stmt == null) {
            return;
        }
        if (stmt.isExpressionStmt()) {
            Expression expr = stmt.asExpressionStmt().getExpression();
            if (expr.isVariableDeclarationExpr()) {
                VariableDeclarationExpr vde = expr.asVariableDeclarationExpr();
                String typeStr = resolveType(vde.getElementType().asString(), importMap);
                for (VariableDeclarator vd : vde.getVariables()) {
                    String varName = vd.getNameAsString();
                    variableTypes.put(varName, typeStr);
                    if (vd.getInitializer().isPresent()) {
                        Expression init = vd.getInitializer().get();
                        if (expressionReadsWebInput(init)) {
                            out.put(varName, typeStr);
                            recordCategory(categoriesOut, varName, categoryOfWebRead(init));
                        }
                    }
                }
            } else if (expr.isAssignExpr()) {
                com.github.javaparser.ast.expr.AssignExpr ae = expr.asAssignExpr();
                if (ae.getTarget().isNameExpr()) {
                    String name = ae.getTarget().asNameExpr().getNameAsString();
                    String type = variableTypes.getOrDefault(name, "java.lang.Object");
                    if (expressionReadsWebInput(ae.getValue())) {
                        out.put(name, type);
                        recordCategory(categoriesOut, name, categoryOfWebRead(ae.getValue()));
                    }
                }
            }
        } else if (stmt.isBlockStmt()) {
            for (Statement s : stmt.asBlockStmt().getStatements()) {
                visitStatement(s, out, categoriesOut, variableTypes, importMap);
            }
        } else if (stmt.isIfStmt()) {
            IfStmt ifStmt = stmt.asIfStmt();
            if (ifStmt.getThenStmt().isBlockStmt()) {
                for (Statement s : ifStmt.getThenStmt().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            } else {
                visitStatement(ifStmt.getThenStmt(), out, categoriesOut, variableTypes, importMap);
            }
            if (ifStmt.getElseStmt().isPresent()) {
                Statement el = ifStmt.getElseStmt().get();
                if (el.isBlockStmt()) {
                    for (Statement s : el.asBlockStmt().getStatements()) {
                        visitStatement(s, out, categoriesOut, variableTypes, importMap);
                    }
                } else if (el.isIfStmt()) {
                    visitStatement(el, out, categoriesOut, variableTypes, importMap);
                } else {
                    visitStatement(el, out, categoriesOut, variableTypes, importMap);
                }
            }
        } else if (stmt.isForStmt()) {
            ForStmt forStmt = stmt.asForStmt();
            if (forStmt.getBody().isBlockStmt()) {
                for (Statement s : forStmt.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            } else {
                visitStatement(forStmt.getBody(), out, categoriesOut, variableTypes, importMap);
            }
        } else if (stmt.isForEachStmt()) {
            ForEachStmt fe = stmt.asForEachStmt();
            if (fe.getBody().isBlockStmt()) {
                for (Statement s : fe.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            } else {
                visitStatement(fe.getBody(), out, categoriesOut, variableTypes, importMap);
            }
        } else if (stmt.isWhileStmt()) {
            WhileStmt w = stmt.asWhileStmt();
            if (w.getBody().isBlockStmt()) {
                for (Statement s : w.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            } else {
                visitStatement(w.getBody(), out, categoriesOut, variableTypes, importMap);
            }
        } else if (stmt.isTryStmt()) {
            TryStmt t = stmt.asTryStmt();
            for (Statement s : t.getTryBlock().getStatements()) {
                visitStatement(s, out, categoriesOut, variableTypes, importMap);
            }
            for (CatchClause c : t.getCatchClauses()) {
                for (Statement s : c.getBody().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            }
            t.getFinallyBlock().ifPresent(fb -> {
                for (Statement s : fb.getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap);
                }
            });
        }
    }

    /**
     * RHS 表达式是否在任意调用深度上命中 Web 读请求 API（含链式调用末端）。
     */
    static boolean expressionReadsWebInput(Expression expr) {
        if (expr.isMethodCallExpr()) {
            return methodCallReadsWebInput(expr.asMethodCallExpr());
        }
        if (expr.isCastExpr()) {
            return expr.asCastExpr().getExpression() != null && expressionReadsWebInput(expr.asCastExpr().getExpression());
        }
        if (expr.isEnclosedExpr()) {
            return expressionReadsWebInput(expr.asEnclosedExpr().getInner());
        }
        if (expr.isConditionalExpr()) {
            com.github.javaparser.ast.expr.ConditionalExpr c = expr.asConditionalExpr();
            return expressionReadsWebInput(c.getThenExpr()) || expressionReadsWebInput(c.getElseExpr());
        }
        return false;
    }

    private static boolean methodCallReadsWebInput(MethodCallExpr mc) {
        String name = mc.getNameAsString();
        if (WEB_INPUT_READ_METHODS.contains(name)) {
            return true;
        }
        for (Expression arg : mc.getArguments()) {
            if (expressionReadsWebInput(arg)) {
                return true;
            }
        }
        return mc.getScope().map(WebFrameworkTaintSourceCollector::expressionReadsWebInput).orElse(false);
    }

    /**
     * TODO-138：Web 读取表达式的细档类别（SourceType 名称）；非 Web 读取返回 null。
     * 与 {@link #expressionReadsWebInput} 同结构镜像，首个命中的读取方法决定类别。
     */
    static String categoryOfWebRead(Expression expr) {
        if (expr.isMethodCallExpr()) {
            MethodCallExpr mc = expr.asMethodCallExpr();
            TaintSource.SourceType category = WEB_READ_METHOD_CATEGORIES.get(mc.getNameAsString());
            if (category != null) {
                return category.name();
            }
            for (Expression arg : mc.getArguments()) {
                String inner = categoryOfWebRead(arg);
                if (inner != null) {
                    return inner;
                }
            }
            return mc.getScope().map(WebFrameworkTaintSourceCollector::categoryOfWebRead).orElse(null);
        }
        if (expr.isCastExpr()) {
            return expr.asCastExpr().getExpression() != null ? categoryOfWebRead(expr.asCastExpr().getExpression()) : null;
        }
        if (expr.isEnclosedExpr()) {
            return categoryOfWebRead(expr.asEnclosedExpr().getInner());
        }
        if (expr.isConditionalExpr()) {
            com.github.javaparser.ast.expr.ConditionalExpr c = expr.asConditionalExpr();
            String then = categoryOfWebRead(c.getThenExpr());
            return then != null ? then : categoryOfWebRead(c.getElseExpr());
        }
        return null;
    }

    /** 细档记录：categoriesOut 为空（调用方不需要细档）或类别未识别（null）时跳过。 */
    private static void recordCategory(Map<String, String> categoriesOut, String varName, String category) {
        if (categoriesOut == null || category == null) {
            return;
        }
        categoriesOut.putIfAbsent(varName, category);
    }

    /**
     * 从调用 scope 解析接收者变量名（支持 fieldAccess，如 this.dao / dao）。
     */
    private static String resolveReceiverName(Expression scope) {
        if (scope == null) {
            return null;
        }
        if (scope.isNameExpr()) {
            return scope.asNameExpr().getNameAsString();
        }
        if (scope.isFieldAccessExpr()) {
            com.github.javaparser.ast.expr.FieldAccessExpr fa = scope.asFieldAccessExpr();
            Expression inner = fa.getScope();
            if (inner != null && inner.isNameExpr()) {
                return inner.asNameExpr().getNameAsString();
            }
        }
        return null;
    }
}
