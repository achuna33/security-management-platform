package com.codeaudit.code_audit_backend.audit.parser;

import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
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
 * 从 Spring / Spring Boot / Servlet(Tomcat) / JAX-RS（TODO-175）相关 API 与绑定注解中收集「Web 输入」污点源，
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
     * Spring MVC / WebFlux、JAX-RS、Solon（J04-1）等：绑定到 HTTP 输入的形参注解简单名。
     * 注意：Solon 的 @Param 与 MyBatis @Param 同名，不在此集合——由
     * {@link #isSolonParamAnnotation} 按 import 表做 FQN 判定后单独收集。
     */
    private static final Set<String> WEB_BINDING_PARAM_ANNOTATIONS = new HashSet<>(Arrays.asList(
            // Spring MVC / WebFlux
            "RequestParam",
            "PathVariable",
            "RequestBody",
            "ModelAttribute",
            "CookieValue",
            "RequestHeader",
            "RequestPart",
            "MatrixVariable",
            // JAX-RS（javax.ws.rs / jakarta.ws.rs，简单名同名）
            "QueryParam",
            "FormParam",
            "HeaderParam",
            "CookieParam",
            "PathParam",
            "BeanParam"
    ));

    /**
     * 与其他常用库同名的绑定注解（Solon @Param ↔ MyBatis @Param、Solon @Body ↔ Retrofit @Body）：
     * 仅当 import 表证明是 org.noear.solon.annotation.* 时才按 Web 绑定处理。
     */
    private static final String SOLON_ANNOTATION_PREFIX = "org.noear.solon.annotation.";

    /**
     * Spring MVC / WebFlux、JAX-RS、Solon（J04-1）等：标识方法本身是 HTTP handler 的注解。
     * JAX-RS 动词注解（GET/POST/...）与 Solon 动词注解（Get/Post/...）为精确简单名匹配，
     * 不会误伤同名的其他标识符；Solon @Mapping 与 MapStruct @Mapping 同名，
     * 由 {@link #hasSolonHandlerAnnotation} 按 import 表判定。
     */
    private static final Set<String> WEB_HANDLER_METHOD_ANNOTATIONS = new HashSet<>(Arrays.asList(
            // Spring MVC / WebFlux
            "RequestMapping",
            "GetMapping",
            "PostMapping",
            "PutMapping",
            "DeleteMapping",
            "PatchMapping",
            // JAX-RS 方法级注解（@Path 也可用于子资源定位器）
            "Path",
            "GET",
            "POST",
            "PUT",
            "DELETE",
            "HEAD",
            "OPTIONS",
            "PATCH",
            // Solon 动词注解（org.noear.solon.annotation.*；@Mapping 单独 FQN 判定）
            "Get",
            "Post",
            "Put",
            "Delete"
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
            // JAX-RS @Context 注入型形参（TODO-175）：框架上下文载体，非用户数据
            "HttpHeaders", "UriInfo", "SecurityContext", "ContainerRequestContext",
            "AsyncResponse", "ResourceContext", "Providers", "Request",
            // Servlet/JSP 上下文
            "ServletContext", "ServletConfig", "PageContext",
            // 老 Spring MVC 绑定结果异常（J04-1：XML 配置式一代 onSubmit 第三参）
            "BindException",
            // Netty / Vert.x 注入载体（J04-1）：网络/路由上下文，消息本体另行标污
            "ChannelHandlerContext", "Channel", "EventLoop",
            "RoutingContext", "HttpServerRequest", "HttpServerResponse", "Buffer",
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
            "getOriginalFilename",
            // Vert.x（J04-1）：HttpServerRequest.getParam / getFormAttribute（接收者无关，方法名口径同 getHeader）
            "getParam",
            "getFormAttribute",
            // JFinal（J04-1）：Controller.getPara 系（无接收者调用）
            "getPara",
            "getParaMap",
            "getParaValues"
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
            // JAX-RS 绑定注解（TODO-175）
            put("QueryParam", TaintSource.SourceType.HTTP_PARAMETER);
            put("FormParam", TaintSource.SourceType.HTTP_PARAMETER);
            put("PathParam", TaintSource.SourceType.PATH_VARIABLE);
            put("HeaderParam", TaintSource.SourceType.HTTP_HEADER);
            put("CookieParam", TaintSource.SourceType.COOKIE);
            put("BeanParam", TaintSource.SourceType.HTTP_PARAMETER);
            // Solon 绑定注解（J04-1，FQN 判定后进入）
            put("Param", TaintSource.SourceType.HTTP_PARAMETER);
            put("Body", TaintSource.SourceType.HTTP_BODY);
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
            // Vert.x / JFinal（J04-1）
            put("getParam", TaintSource.SourceType.HTTP_PARAMETER);
            put("getFormAttribute", TaintSource.SourceType.HTTP_PARAMETER);
            put("getPara", TaintSource.SourceType.HTTP_PARAMETER);
            put("getParaMap", TaintSource.SourceType.HTTP_PARAMETER);
            put("getParaValues", TaintSource.SourceType.HTTP_PARAMETER);
        }
    };

    /**
     * Zip Slip 专项污点源（ZIP_ENTRY 档）：压缩包条目 API。<b>接收者类型门控</b>——
     * {@code getName} 是常见方法名，只有接收者声明类型是 ZipEntry/JarEntry（或条目流
     * ZipInputStream/JarInputStream 的 getNextEntry）才认定为压缩包条目读取；
     * 类型解析不到就不认（不猜，宁缺勿滥）。
     */
    private static final Set<String> ZIP_ENTRY_RECEIVER_TYPES = new HashSet<>(Arrays.asList(
            "java.util.zip.ZipEntry", "java.util.jar.JarEntry"));
    private static final Set<String> ZIP_STREAM_RECEIVER_TYPES = new HashSet<>(Arrays.asList(
            "java.util.zip.ZipInputStream", "java.util.jar.JarInputStream"));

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

    /**
     * 源 API 证据（规则级源闸门用，见 SastRuleNeo4jEngine 的 sourceRequired 校验）：
     * 本方法体内识别到的污点源 API 形态串，出现序去重。三种形态：
     * <ul>
     *   <li>绑定注解：{@code @RequestParam}（简单名，含 JAX-RS/Solon）；</li>
     *   <li>Web 读取方法：{@code getHeader}；接收者类型可解析时追加
     *       {@code MultipartFile.getOriginalFilename} 形态（规则正则两种写法都能对上）；</li>
     *   <li>压缩包条目读取：{@code ZipEntry.getName} / {@code ZipInputStream.getNextEntry}
     *       （接收者类型门控，与 {@link #collectZipEntrySources} 同口径）。</li>
     * </ul>
     */
    public static Set<String> collectSourceApiEvidence(CodeParser.MethodInfo method, String fullCode) {
        if (fullCode == null || fullCode.trim().isEmpty() || method == null) {
            return Collections.emptySet();
        }
        try {
            JavaParser parser = JavaParsers.light();
            ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
                return Collections.emptySet();
            }
            return collectSourceApiEvidence(method, parseResult.getResult().get());
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return Collections.emptySet();
    }

    /** {@link #collectSourceApiEvidence(CodeParser.MethodInfo, String)} 的已解析上下文重载。 */
    public static Set<String> collectSourceApiEvidence(CodeParser.MethodInfo method, CompilationUnit cu) {
        Set<String> evidence = new LinkedHashSet<>();
        if (cu == null || method == null) {
            return evidence;
        }
        try {
            Optional<MethodDeclaration> mdOpt = findMatchingMethod(cu, method);
            if (!mdOpt.isPresent()) {
                return evidence;
            }
            MethodDeclaration md = mdOpt.get();
            Map<String, String> importMap = extractImportMap(cu);
            Map<String, String> localTypes = buildLocalTypeTable(md, importMap);
            for (Parameter p : md.getParameters()) {
                for (AnnotationExpr ann : p.getAnnotations()) {
                    String simple = annotationSimpleName(ann);
                    if (WEB_BINDING_ANNOTATION_CATEGORIES.containsKey(simple)) {
                        evidence.add("@" + simple);
                    }
                }
            }
            if (md.getBody().isPresent()) {
                for (MethodCallExpr mce : md.findAll(MethodCallExpr.class)) {
                    String name = mce.getNameAsString();
                    String zipEvidence = zipReadEvidence(mce, localTypes);
                    if (zipEvidence != null) {
                        evidence.add(zipEvidence);
                        continue;
                    }
                    if (WEB_INPUT_READ_METHODS.contains(name)) {
                        evidence.add(name);
                        String receiverType = receiverDeclaredType(mce, localTypes);
                        if (receiverType != null) {
                            evidence.add(receiverType + "." + name);
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return evidence;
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
            collectFromStrutsAction(md, cu, importMap, out, categoriesOut);
            collectFromNetworkHandler(md, importMap, out, categoriesOut);
            if (md.getBody().isPresent()) {
                // 请求包装器接收者登记表：变量名 → Web 输入细档类别（构造时吞入 Web 输入的对象）
                Map<String, String> requestWrapperReceivers = new HashMap<>();
                for (Statement stmt : md.getBody().get().getStatements()) {
                    visitStatement(stmt, out, categoriesOut, localTypes, importMap, requestWrapperReceivers);
                }
                // 接收者标记：若某方法调用的实参中内联了 Web 读取（如 dao.query(request.getParameter("id"))），
                // 将该调用的接收者对象变量也标记为污点源，防止追踪在「实参→方法」边处断路。
                // 场景：后续跳方法体直接将 Web 读取作为实参传给 Sink，不经过中间变量赋值。
                collectFromInlineWebArgReceivers(md, out, categoriesOut, localTypes);
                // Zip Slip 专项：压缩包条目读取（接收者类型门控）——findAll 覆盖 while 循环等
                // visitStatement 不到达的语句形态（`while ((e = zis.getNextEntry()) != null)`）
                collectZipEntrySources(md, importMap, out, categoriesOut);
            }
        } catch (Exception e) {
            log.debug("WebFrameworkTaintSourceCollector: {}", e.getMessage());
        }
        return out;
    }

    // ───────── Zip Slip 专项：压缩包条目源（接收者类型门控）与源 API 证据辅助 ─────────

    /**
     * 压缩包条目读取 → 污点种子：接收者（条目/条目流变量）与赋值目标
     * （`String n = entry.getName()`、`while ((e = zis.getNextEntry()) != null)`）都标 ZIP_ENTRY。
     * findAll 全量扫描，不依赖 visitStatement 的语句覆盖（while 循环等形态）。
     */
    private static void collectZipEntrySources(MethodDeclaration md, Map<String, String> importMap,
            Map<String, String> out, Map<String, String> categoriesOut) {
        Map<String, String> localTypes = buildLocalTypeTable(md, importMap);
        for (MethodCallExpr mce : md.findAll(MethodCallExpr.class)) {
            String evidence = zipReadEvidence(mce, localTypes);
            if (evidence == null) {
                continue;
            }
            String receiverVar = resolveReceiverName(mce.getScope().orElse(null));
            String receiverType = receiverVar != null ? localTypes.get(receiverVar) : null;
            String fallbackType = mce.getNameAsString().equals("getNextEntry")
                    ? "java.util.zip.ZipInputStream" : "java.util.zip.ZipEntry";
            String typeValue = receiverType != null ? receiverType : fallbackType;
            if (receiverVar != null) {
                // 条目/条目流对象本身即 zip 内容载体：标污，让后续读点按接收者污点传播
                out.put(receiverVar, typeValue);
                recordCategory(categoriesOut, receiverVar, TaintSource.SourceType.ZIP_ENTRY.name());
            }
            String target = assignedVariableName(mce);
            if (target != null) {
                String declared = localTypes.get(target);
                out.put(target, declared != null ? declared : typeValue);
                recordCategory(categoriesOut, target, TaintSource.SourceType.ZIP_ENTRY.name());
            }
        }
    }

    /**
     * 调用是否是压缩包条目读取（接收者类型门控）；是则返回证据串
     * {@code ZipEntry.getName} / {@code ZipInputStream.getNextEntry}，否则 null。
     * 证据串同时供 {@link #collectSourceApiEvidence} 复用。
     */
    private static String zipReadEvidence(MethodCallExpr mce, Map<String, String> localTypes) {
        String name = mce.getNameAsString();
        boolean entryRead = "getName".equals(name);
        boolean streamRead = "getNextEntry".equals(name);
        if (!entryRead && !streamRead) {
            return null;
        }
        String receiverVar = resolveReceiverName(mce.getScope().orElse(null));
        String receiverType = receiverVar != null ? localTypes.get(receiverVar) : null;
        if (receiverType == null || receiverType.isEmpty()) {
            return null;
        }
        String simple = simpleTypeName(receiverType);
        if (entryRead && matchesZipReceiverType(receiverType, ZIP_ENTRY_RECEIVER_TYPES)) {
            return simple + ".getName";
        }
        if (streamRead && matchesZipReceiverType(receiverType, ZIP_STREAM_RECEIVER_TYPES)) {
            return simple + ".getNextEntry";
        }
        return null;
    }

    /** 接收者声明类型是否落在压缩包 API 集合（FQN 直配或简单名等值——import 表解析失败时形态）。 */
    private static boolean matchesZipReceiverType(String type, Set<String> fqnSet) {
        if (type == null || type.isEmpty()) {
            return false;
        }
        String simple = simpleTypeName(type);
        for (String fqn : fqnSet) {
            if (type.equals(fqn) || fqn.endsWith("." + simple)) {
                return true;
            }
        }
        return false;
    }

    /** 完整局部类型表（形参 + 方法体内全部声明，含 while/try 等 visitStatement 不到达形态）。 */
    private static Map<String, String> buildLocalTypeTable(MethodDeclaration md, Map<String, String> importMap) {
        Map<String, String> types = new HashMap<>();
        for (Parameter p : md.getParameters()) {
            types.put(p.getNameAsString(), resolveType(p.getType().asString(), importMap));
        }
        if (md.getBody().isPresent()) {
            for (VariableDeclarationExpr vde : md.getBody().get().findAll(VariableDeclarationExpr.class)) {
                String type = resolveType(vde.getElementType().asString(), importMap);
                for (VariableDeclarator vd : vde.getVariables()) {
                    types.put(vd.getNameAsString(), type);
                }
            }
        }
        return types;
    }

    /** 读取调用的接收者声明类型简单名（未知返回 null）。 */
    private static String receiverDeclaredType(MethodCallExpr mce, Map<String, String> localTypes) {
        String receiverVar = resolveReceiverName(mce.getScope().orElse(null));
        if (receiverVar == null) {
            return null;
        }
        String type = localTypes.get(receiverVar);
        return type == null || type.isEmpty() ? null : simpleTypeName(type);
    }

    /** 类型文本（FQN 或简名）→ 简单名。 */
    private static String simpleTypeName(String type) {
        int dot = type.lastIndexOf('.');
        return dot >= 0 ? type.substring(dot + 1) : type;
    }

    /**
     * 读取调用的赋值目标变量名：`String n = entry.getName()`（声明初始化）与
     * `e = zis.getNextEntry()`（赋值，含 while 条件内括号包裹形态）；其它上下文返回 null。
     */
    private static String assignedVariableName(MethodCallExpr mce) {
        Node parent = mce.getParentNode().orElse(null);
        int hops = 0;
        while (parent != null && hops < 3) {
            if (parent instanceof VariableDeclarator) {
                return ((VariableDeclarator) parent).getNameAsString();
            }
            if (parent instanceof AssignExpr) {
                AssignExpr assign = (AssignExpr) parent;
                return assign.getTarget().isNameExpr()
                        ? assign.getTarget().asNameExpr().getNameAsString()
                        : null;
            }
            // 只穿透括号/强制转型包裹层（`while ((e = call()) != null)` 的 e 在 AssignExpr 上）
            if (parent instanceof EnclosedExpr || parent instanceof CastExpr) {
                parent = parent.getParentNode().orElse(null);
                hops++;
                continue;
            }
            return null;
        }
        return null;
    }

    /** 注解简单名（去包前缀；带实参的注解取名字部分）。 */
    private static String annotationSimpleName(AnnotationExpr ann) {
        String name = ann.getNameAsString();
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1) : name;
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
                boolean webBinding = WEB_BINDING_PARAM_ANNOTATIONS.contains(simple)
                        // Solon 同名注解（@Param↔MyBatis/@Body↔Retrofit）按 import 表 FQN 判定（J04-1）
                        || (("Param".equals(simple) || "Body".equals(simple))
                                && isSolonAnnotation(ann, importMap));
                if (webBinding) {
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
     * Solon 同名注解判定：注解全名或 import 表证明来自 org.noear.solon.annotation
     * （含通配 import——JavaParser 将 {@code import x.y.*} 存为父包名值）。防止
     * MyBatis @Param / MapStruct @Mapping / Retrofit @Body 等高频同名注解被误判为 Web 绑定。
     */
    static boolean isSolonAnnotation(AnnotationExpr ann, Map<String, String> importMap) {
        String name = ann.getNameAsString();
        if (name.startsWith(SOLON_ANNOTATION_PREFIX)) {
            return true;
        }
        if (solonPackage(importMap.get(simpleName(name)))) {
            return true;
        }
        // 通配 import：import 表中任一值等于 solon 注解包（显式类导入的值是类 FQN，不会恰好等于包名）
        for (String value : importMap.values()) {
            if (solonPackage(value)) {
                return true;
            }
        }
        return false;
    }

    private static boolean solonPackage(String fqn) {
        if (fqn == null) {
            return false;
        }
        return fqn.startsWith(SOLON_ANNOTATION_PREFIX) || fqn.equals("org.noear.solon.annotation");
    }

    /** Solon @Mapping（与 MapStruct @Mapping 同名）handler 判定。 */
    private static boolean hasSolonHandlerAnnotation(MethodDeclaration md, Map<String, String> importMap) {
        for (AnnotationExpr ann : md.getAnnotations()) {
            if ("Mapping".equals(simpleName(ann.getNameAsString())) && isSolonAnnotation(ann, importMap)) {
                return true;
            }
        }
        return false;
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
                && !hasSolonHandlerAnnotation(md, importMap)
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

    /**
     * TODO-176：Struts2 动作入口建模（dvja：request 参数 → params 拦截器 setter 注入 → 字段 → execute → sink）。
     * <ul>
     *   <li>动作类判定（AST 精确匹配，非子串）：extends ActionSupport（xwork2/struts2 任一包）、
     *       implements Action/ServletRequestAware/SessionAware/ParameterAware、类名 *Action；</li>
     *   <li>public setter 单形参按 HTTP_PARAMETER 记源（params 拦截器按请求参数名反射调用 setter）；</li>
     *   <li>ActionContext.getContext().getParameter() / ServletActionContext.getRequest() 链式读取
     *       由 {@link #WEB_INPUT_READ_METHODS} 按方法名既有口径覆盖，无需特判。</li>
     * </ul>
     */
    private static void collectFromStrutsAction(MethodDeclaration md, CompilationUnit cu,
            Map<String, String> importMap, Map<String, String> out, Map<String, String> categoriesOut) {
        com.github.javaparser.ast.body.ClassOrInterfaceDeclaration clazz =
                md.findAncestor(com.github.javaparser.ast.body.ClassOrInterfaceDeclaration.class).orElse(null);
        if (clazz == null || !isStrutsActionClass(clazz)) {
            return;
        }
        String methodName = md.getNameAsString();
        if (!isStrutsSetterMethod(md)) {
            // TODO-186 字段流：非 setter 方法（execute 等）收集时，为动作类全部 Web 绑定
            // setter 播种对应访问器伪源（getX）——params 拦截器经 setter 写入字段后，
            // 方法体内经 getter 读出的值即为外部输入（dvja：setIp→getIp→Runtime.exec）。
            // 键取访问器名（\b 边界正则键匹配防碰撞）；提取器侧「无作用域无实参调用名」
            // 作为伪叶子参与关系闭包（DefaultCodeParser.extractVariablesFromExpression），
            // 两端配套后跨方法字段流在单方法核内闭环。注入型/排除型 setter 不产生字段污点。
            for (MethodDeclaration candidate : clazz.getMethods()) {
                if (!isStrutsSetterMethod(candidate)) {
                    continue;
                }
                Parameter setterParam = candidate.getParameter(0);
                String setterType = resolveType(setterParam.getType().asString(), importMap);
                if (!isSimpleWebBindableType(setterType)) {
                    continue;
                }
                String accessor = "get" + candidate.getNameAsString().substring(3);
                out.putIfAbsent(accessor, setterType);
                if (categoriesOut != null) {
                    categoriesOut.putIfAbsent(accessor,
                            TaintSource.SourceType.HTTP_PARAMETER.name());
                }
            }
            return;
        }
        Parameter param = md.getParameter(0);
        String type = resolveType(param.getType().asString(), importMap);
        if (isImplicitBindingExcludedType(type)) {
            return;
        }
        // setServletRequest(HttpServletRequest) 等框架注入型 setter 的参数本身不标，
        // 但该 request 字段后续 getParameter 调用由 WEB_INPUT_READ_METHODS 覆盖
        if (isSimpleWebBindableType(type)) {
            out.putIfAbsent(param.getNameAsString(), type);
            if (categoriesOut != null) {
                categoriesOut.putIfAbsent(param.getNameAsString(),
                        TaintSource.SourceType.HTTP_PARAMETER.name());
            }
        }
    }

    /** Struts2 动作类判定：父类/接口简单名精确匹配或 *Action 命名约定。 */
    static boolean isStrutsActionClass(com.github.javaparser.ast.body.ClassOrInterfaceDeclaration clazz) {
        String className = clazz.getNameAsString();
        if (className.endsWith("Action")) {
            return true;
        }
        if (clazz.getExtendedTypes() != null) {
            for (com.github.javaparser.ast.type.ClassOrInterfaceType parent : clazz.getExtendedTypes()) {
                String simple = simpleName(parent.getNameAsString());
                if ("ActionSupport".equals(simple)) {
                    return true;
                }
            }
        }
        if (clazz.getImplementedTypes() != null) {
            for (com.github.javaparser.ast.type.ClassOrInterfaceType face : clazz.getImplementedTypes()) {
                String simple = simpleName(face.getNameAsString());
                if ("Action".equals(simple) || "ServletRequestAware".equals(simple)
                        || "SessionAware".equals(simple) || "ParameterAware".equals(simple)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Struts2 参数绑定 setter：public setXxx(单参)（含 setServletRequest 注入回调，其类型走排除表）。 */
    private static boolean isStrutsSetterMethod(MethodDeclaration md) {
        String name = md.getNameAsString();
        if (!md.isPublic() || name.length() <= 3 || !name.startsWith("set")
                || !Character.isUpperCase(name.charAt(3)) || md.getParameters().size() != 1) {
            return false;
        }
        return md.getBody().isPresent();
    }

    /**
     * J04-1：Netty 入站处理器入口（channelRead/messageReceived）——
     * 首参 ChannelHandlerContext 为注入载体（排除表），其余形参（远端消息本体）按网络输入标污。
     */
    private static void collectFromNetworkHandler(MethodDeclaration md, Map<String, String> importMap,
            Map<String, String> out, Map<String, String> categoriesOut) {
        String name = md.getNameAsString();
        if (!"channelRead".equals(name) && !"messageReceived".equals(name)) {
            return;
        }
        if (md.getParameters().isEmpty()) {
            return;
        }
        String firstType = resolveType(md.getParameter(0).getType().asString(), importMap);
        if (!firstType.endsWith("ChannelHandlerContext")) {
            return;
        }
        for (int i = 1; i < md.getParameters().size(); i++) {
            Parameter param = md.getParameter(i);
            String type = resolveType(param.getType().asString(), importMap);
            out.putIfAbsent(param.getNameAsString(), type);
            if (categoriesOut != null) {
                categoriesOut.putIfAbsent(param.getNameAsString(),
                        TaintSource.SourceType.HTTP_BODY.name());
            }
        }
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
            Map<String, String> categoriesOut, Map<String, String> variableTypes, Map<String, String> importMap,
            Map<String, String> requestWrapperReceivers) {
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
                        } else if (readsFromRequestWrapper(init, requestWrapperReceivers)) {
                            out.put(varName, typeStr);
                            recordCategory(categoriesOut, varName,
                                    requestWrapperReadCategory(init, requestWrapperReceivers));
                        } else if (init.isObjectCreationExpr()) {
                            registerRequestWrapper(init.asObjectCreationExpr(), varName, variableTypes,
                                    out, categoriesOut, requestWrapperReceivers);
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
                    } else if (readsFromRequestWrapper(ae.getValue(), requestWrapperReceivers)) {
                        out.put(name, type);
                        recordCategory(categoriesOut, name,
                                requestWrapperReadCategory(ae.getValue(), requestWrapperReceivers));
                    }
                }
            }
        } else if (stmt.isBlockStmt()) {
            for (Statement s : stmt.asBlockStmt().getStatements()) {
                visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
        } else if (stmt.isIfStmt()) {
            IfStmt ifStmt = stmt.asIfStmt();
            if (ifStmt.getThenStmt().isBlockStmt()) {
                for (Statement s : ifStmt.getThenStmt().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            } else {
                visitStatement(ifStmt.getThenStmt(), out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
            if (ifStmt.getElseStmt().isPresent()) {
                Statement el = ifStmt.getElseStmt().get();
                if (el.isBlockStmt()) {
                    for (Statement s : el.asBlockStmt().getStatements()) {
                        visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                    }
                } else if (el.isIfStmt()) {
                    visitStatement(el, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                } else {
                    visitStatement(el, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            }
        } else if (stmt.isForStmt()) {
            ForStmt forStmt = stmt.asForStmt();
            if (forStmt.getBody().isBlockStmt()) {
                for (Statement s : forStmt.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            } else {
                visitStatement(forStmt.getBody(), out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
        } else if (stmt.isForEachStmt()) {
            ForEachStmt fe = stmt.asForEachStmt();
            if (fe.getBody().isBlockStmt()) {
                for (Statement s : fe.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            } else {
                visitStatement(fe.getBody(), out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
        } else if (stmt.isWhileStmt()) {
            WhileStmt w = stmt.asWhileStmt();
            if (w.getBody().isBlockStmt()) {
                for (Statement s : w.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            } else {
                visitStatement(w.getBody(), out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
        } else if (stmt.isTryStmt()) {
            TryStmt t = stmt.asTryStmt();
            for (Statement s : t.getTryBlock().getStatements()) {
                visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
            }
            for (CatchClause c : t.getCatchClauses()) {
                for (Statement s : c.getBody().getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            }
            t.getFinallyBlock().ifPresent(fb -> {
                for (Statement s : fb.getStatements()) {
                    visitStatement(s, out, categoriesOut, variableTypes, importMap, requestWrapperReceivers);
                }
            });
        }
    }

    /**
     * 请求包装器读取判定：RHS 是对「构造时吞入 Web 输入的对象」的取值调用
     * （如 SeparateClassRequest 型包装器的 getTheParameter/getTheCookie…）。
     * 包装器实例本身不进污点表（非字符串值，直接标污会产生跨方法噪音），
     * 仅登记接收者；其取值调用的返回值按 Web 输入标记。
     * <p>读动词须点名请求数据类别（param/header/cookie/query/input/body/part/attribute）：
     * 泛名取值（如 getValue）不标——OWASP 助手类 getTheValue 即返回硬编码常量的
     * 「安全源」，泛名放行会整体污染该类用例（基准实测误报源）。
     */
    static boolean readsFromRequestWrapper(Expression expr, Map<String, String> requestWrapperReceivers) {
        if (!expr.isMethodCallExpr() || requestWrapperReceivers.isEmpty()) {
            return false;
        }
        com.github.javaparser.ast.expr.MethodCallExpr mc = expr.asMethodCallExpr();
        if (!mc.getScope().isPresent() || !isRequestDataReadVerb(mc.getNameAsString())) {
            return false;
        }
        Expression scope = mc.getScope().get();
        if (scope.isNameExpr()) {
            return requestWrapperReceivers.containsKey(scope.asNameExpr().getNameAsString());
        }
        // 内联形态：new Wrapper(request.getParameter(...)).getTheParameter(...)
        return scope.isObjectCreationExpr()
                && objectCreationArgumentWebCategory(scope.asObjectCreationExpr(), null, null) != null;
    }

    /** 读动词是否点名请求数据类别（大小写不敏感子串）。 */
    private static boolean isRequestDataReadVerb(String methodName) {
        if (methodName == null) {
            return false;
        }
        String lower = methodName.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("param") || lower.contains("header") || lower.contains("cookie")
                || lower.contains("query") || lower.contains("input") || lower.contains("body")
                || lower.contains("part") || lower.contains("attribute");
    }

    /** 包装器取值调用的 Web 细档类别：优先接收者登记的类别，缺省 HTTP_PARAMETER。 */
    private static String requestWrapperReadCategory(Expression expr,
            Map<String, String> requestWrapperReceivers) {
        Expression scope = expr.asMethodCallExpr().getScope().orElse(null);
        if (scope != null && scope.isNameExpr()) {
            String category = requestWrapperReceivers.get(scope.asNameExpr().getNameAsString());
            if (category != null) {
                return category;
            }
        }
        return TaintSource.SourceType.HTTP_PARAMETER.name();
    }

    /**
     * 构造实参吞入 Web 输入（Web 读表达式 / Servlet 请求型变量）时，
     * 登记该实例为请求包装器接收者。
     */
    private static void registerRequestWrapper(com.github.javaparser.ast.expr.ObjectCreationExpr ctor,
            String varName, Map<String, String> variableTypes,
            Map<String, String> out, Map<String, String> categoriesOut,
            Map<String, String> requestWrapperReceivers) {
        String category = objectCreationArgumentWebCategory(ctor, variableTypes, categoriesOut);
        if (category != null) {
            requestWrapperReceivers.put(varName, category);
        }
    }

    /**
     * 构造实参中首个 Web 输入的细档类别；无则 null。
     * variableTypes/categoriesOut 可空（内联形态仅做 Web 读表达式判定）。
     */
    private static String objectCreationArgumentWebCategory(
            com.github.javaparser.ast.expr.ObjectCreationExpr ctor,
            Map<String, String> variableTypes, Map<String, String> categoriesOut) {
        for (Expression arg : ctor.getArguments()) {
            if (expressionReadsWebInput(arg)) {
                return categoryOfWebRead(arg);
            }
            if (arg.isNameExpr() && variableTypes != null) {
                String type = variableTypes.get(arg.asNameExpr().getNameAsString());
                if (type != null && isServletRequestCarrierType(type)) {
                    return TaintSource.SourceType.HTTP_PARAMETER.name();
                }
            }
        }
        return null;
    }

    /** Servlet 请求载体类型（javax/jakarta HttpServletRequest、ServletRequest、Spring WebRequest）。 */
    private static boolean isServletRequestCarrierType(String type) {
        return type != null && (type.endsWith("HttpServletRequest")
                || type.endsWith("ServletRequest")
                || type.endsWith("WebRequest"));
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
