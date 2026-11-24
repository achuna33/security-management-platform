package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.ArrayInitializerExpr;
import com.github.javaparser.ast.expr.MemberValuePair;
import com.github.javaparser.ast.expr.NormalAnnotationExpr;
import com.github.javaparser.ast.expr.SingleMemberAnnotationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Java 注解/形态路由入口提取器（TODO-191 PR-A）——把源文件中的对外暴露方法提取为
 * {@link EntryRecord} 清单，供入口巡检轨道作审计单元。
 *
 * <p>覆盖形态（与 TODO-175~181 框架兼容面同族）：
 * Spring MVC 注解路由（类级前缀拼接）、JAX-RS（动词注解 + @Path，import 门控）、
 * Solon（@Mapping/动词注解，import 门控防 MapStruct 撞名——沿用
 * {@code WebFrameworkTaintSourceCollector} J04-1 的判定纪律）、Servlet 动词方法 +
 * HttpServlet 子类公开非生命周期方法（过近似，覆盖管理面板类自定义入口）、
 * Struts2 动作方法、Spring XML 表单控制器（SimpleFormController 系）、
 * Vert.x（RoutingContext 形参）、Netty（channelRead/messageReceived）、JFinal Controller。</p>
 *
 * <p>边界（尽力而为语义）：dubbo/web.xml/struts.xml 等配置声明式入口不在本提取器
 * （由 {@code FrameworkConfigEntryRegistry} 承载，PR-F 并轨）；JSP/非 Java 文件不处理。
 * 语言级别 Java 8。</p>
 */
@Slf4j
public final class AnnotationRouteEntryExtractor {

    private AnnotationRouteEntryExtractor() {
    }

    /** Spring MVC 方法级路由注解 → HTTP 动词。 */
    private static final Set<String> SPRING_METHOD_MAPPINGS = new HashSet<String>(Arrays.asList(
            "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"));

    /** JAX-RS 动词注解（import 门控）。 */
    private static final Set<String> JAXRS_VERBS = new HashSet<String>(Arrays.asList(
            "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"));

    /** Solon 动词注解（import 门控）。 */
    private static final Set<String> SOLON_VERBS = new HashSet<String>(Arrays.asList(
            "Get", "Post", "Put", "Delete"));

    /** Web 绑定注解（形参注入 → injectedParams；@Param 由 Solon import 单独门控）。 */
    private static final Set<String> WEB_BINDING_ANNOTATIONS = new HashSet<String>(Arrays.asList(
            "RequestParam", "PathVariable", "RequestBody", "ModelAttribute", "CookieValue",
            "RequestHeader", "RequestPart", "MatrixVariable",
            "QueryParam", "FormParam", "HeaderParam", "CookieParam", "PathParam", "BeanParam"));

    private static final Set<String> SERVLET_VERB_METHODS = new HashSet<String>(Arrays.asList(
            "doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions", "doTrace", "service"));

    private static final Set<String> SERVLET_LIFECYCLE_METHODS = new HashSet<String>(Arrays.asList(
            "init", "destroy", "getServletInfo", "getServletConfig", "log"));

    private static final Set<String> SPRING_XML_FORM_METHODS = new HashSet<String>(Arrays.asList(
            "onSubmit", "handleRequestInternal", "handleRequest"));

    private static final Set<String> NETTY_MESSAGE_METHODS = new HashSet<String>(Arrays.asList(
            "channelRead", "messageReceived"));

    private static final Set<String> WRITE_OPERATION_NAME_PREFIXES = new HashSet<String>(Arrays.asList(
            "save", "update", "delete", "remove", "create", "add", "insert", "wipe",
            "submit", "modify", "edit", "doPost", "doPut", "doDelete"));

    // ── 控制面入口提取（基准评测 v2 驱动，2026-10-31）──
    // SecurityConfig（@Configuration + SecurityFilterChain / WebSecurityConfigurerAdapter）
    // Filter/Interceptor（implements Filter/HandlerInterceptor/ContainerRequestFilter）
    // Dubbo Provider（@DubboService）
    // 这些控制面是鉴权决策发生的位置——Agent 需巡检它们才能发现配置缺口

    private static final Set<String> CONTROL_PLANE_CLASS_MARKERS = new HashSet<String>(Arrays.asList(
            "SecurityFilterChain", "WebSecurityConfigurerAdapter", "FilterChainProxy"));

    private static final Set<String> CONTROL_PLANE_INTERFACE_MARKERS = new HashSet<String>(Arrays.asList(
            "Filter", "HandlerInterceptor", "ContainerRequestFilter", "RequestFilter",
            "AsyncFilter", "OncePerRequestFilter"));

    private static final Set<String> CONTROL_PLANE_METHOD_ANNOTATIONS = new HashSet<String>(Arrays.asList(
            "Bean", "DubboService", "RpcService"));

    /** 提取一个源文件的全部入口（解析失败返回空清单并计数由调用方处理）。默认口径打分。 */
    public static List<EntryRecord> extract(String source, String filePath) {
        return extract(source, filePath, false);
    }

    /**
     * 同上；{@code scoringV2} 为 true 时按 TODO-227 / W1 修正口径重算画像与优先级
     * （{@link EntryScoring#applyV2}），false 时行为与两参重载逐字节一致。
     */
    public static List<EntryRecord> extract(String source, String filePath, boolean scoringV2) {
        List<EntryRecord> records = extract0(source, filePath);
        if (scoringV2) {
            for (EntryRecord record : records) {
                EntryScoring.applyV2(record);
            }
        }
        return records;
    }

    private static List<EntryRecord> extract0(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        ParseResult<CompilationUnit> parsed = JavaParsers.light().parse(source);
        if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
            return records;
        }
        CompilationUnit cu = parsed.getResult().get();
        String packageName = cu.getPackageDeclaration().isPresent()
                ? cu.getPackageDeclaration().get().getNameAsString() : "";
        Set<String> importFqns = new HashSet<String>();
        for (com.github.javaparser.ast.ImportDeclaration imp : cu.getImports()) {
            importFqns.add(imp.getNameAsString());
        }
        boolean solonImport = hasImportPrefix(importFqns, "org.noear.solon.annotation.");
        boolean jaxrsImport = hasImportPrefix(importFqns, "javax.ws.rs.") || hasImportPrefix(importFqns, "jakarta.ws.rs.");
        boolean jfinalImport = hasImportPrefix(importFqns, "com.jfinal.");
        boolean springWebImport = hasImportPrefix(importFqns, "org.springframework.web.");

        for (ClassOrInterfaceDeclaration clazz : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            String className = clazz.getNameAsString();
            String classFqn = packageName.isEmpty() ? className : packageName + "." + className;
            Set<String> supers = new HashSet<String>();
            for (ClassOrInterfaceType t : clazz.getExtendedTypes()) {
                supers.add(baseName(t));
            }
            for (ClassOrInterfaceType t : clazz.getImplementedTypes()) {
                supers.add(baseName(t));
            }
            boolean servletClass = supers.contains("HttpServlet") || supers.contains("GenericServlet")
                    || supers.contains("Servlet") || clazz.getAnnotationByName("WebServlet").isPresent();
            boolean strutsClass = supers.contains("ActionSupport") || supers.contains("Action")
                    || (className.endsWith("Action") && hasImportPrefix(importFqns, "com.opensymphony.xwork2."));
            boolean jfinalClass = supers.contains("Controller") && jfinalImport;
            boolean springXmlFormClass = (supers.contains("SimpleFormController")
                    || supers.contains("AbstractController") || supers.contains("AbstractCommandController"))
                    && springWebImport;

            String classRoutePrefix = firstNonEmpty(
                    annotationRouteValue(clazz.getAnnotationByName("RequestMapping").orElse(null)),
                    jaxrsImport ? annotationRouteValue(clazz.getAnnotationByName("Path").orElse(null)) : null,
                    solonImport ? annotationRouteValue(clazz.getAnnotationByName("Mapping").orElse(null)) : null);

            for (MethodDeclaration method : clazz.getMethods()) {
                EntryRecord record = buildRecord(method, filePath, className, classFqn,
                        classRoutePrefix, solonImport, jaxrsImport, servletClass, strutsClass,
                        jfinalClass, springXmlFormClass);
                if (record != null) {
                    records.addAll(expandSpringBindings(clazz, method, record));
                }
            }
        }
        // ── 控制面入口提取（v2 基准驱动，2026-10-31）──
        records.addAll(extractControlPlaneEntries(cu, filePath));
        return records;
    }

    private static List<EntryRecord> expandSpringBindings(ClassOrInterfaceDeclaration owner,
            MethodDeclaration method, EntryRecord original) {
        if (!"spring-mvc".equals(original.getFramework())) {
            return java.util.Collections.singletonList(original);
        }
        AnnotationExpr mapping = null;
        for (String name : SPRING_METHOD_MAPPINGS) {
            if (method.getAnnotationByName(name).isPresent()) {
                mapping = method.getAnnotationByName(name).get();
                break;
            }
        }
        AnnotationExpr classMapping = owner.getAnnotationByName("RequestMapping").orElse(null);
        List<String> prefixes = routeValues(classMapping);
        List<String> paths = routeValues(mapping);
        List<String> verbs = new ArrayList<String>();
        if (mapping != null && !"RequestMapping".equals(mapping.getNameAsString())) {
            verbs.add(original.getHttpMethod());
        } else {
            verbs.addAll(methodValues(mapping));
        }
        List<String> classVerbs = methodValues(classMapping);
        if (verbs.isEmpty()) {
            verbs.addAll(classVerbs);
        }
        if (verbs.isEmpty()) {
            verbs.add(null);
        }
        List<EntryRecord> variants = new ArrayList<EntryRecord>();
        for (String prefix : prefixes) {
            for (String path : paths) {
                for (String verb : verbs) {
                    if (variants.size() >= 5000) {
                        throw new IllegalArgumentException("JAVA_ROUTE_VARIANT_LIMIT");
                    }
                    EntryRecord variant = new EntryRecord();
                    variant.setFramework(original.getFramework());
                    variant.setEntryKind(original.getEntryKind());
                    variant.setHttpMethod(verb);
                    variant.setRoute(joinRoute(prefix, path));
                    variant.setClassName(original.getClassName());
                    variant.setClassFqn(original.getClassFqn());
                    variant.setMethodName(original.getMethodName());
                    variant.setLogicalId(original.getLogicalId());
                    variant.setFilePath(original.getFilePath());
                    variant.setLine(original.getLine());
                    variant.setParamProfile(original.getParamProfile());
                    variant.setPriorityScore(original.getPriorityScore());
                    variant.setLanguage("java");
                    variant.getProvenance().add("source:spring-mapping");
                    java.util.Map<String, Object> mount = new java.util.TreeMap<String, Object>();
                    mount.put("class", owner.getNameAsString());
                    mount.put("prefix", prefix);
                    mount.put("origin", original.getFilePath() + ":" + owner.getBegin().map(position -> position.line).orElse(0));
                    variant.getMountChain().add(mount);
                    if (!classVerbs.isEmpty() && !classVerbs.contains(verb)) {
                        variant.getTransportBinding().put("methodScopeResolution", "CONFLICT_REQUIRES_FRAMEWORK_RESOLUTION");
                    }
                    for (String attribute : Arrays.asList("params", "headers", "consumes", "produces")) {
                        String classValue = annotationAttribute(classMapping, attribute);
                        String methodValue = annotationAttribute(mapping, attribute);
                        if (classValue != null) {
                            variant.getTransportBinding().put("class:" + attribute, classValue);
                        }
                        if (methodValue != null) {
                            variant.getTransportBinding().put("method:" + attribute, methodValue);
                        }
                    }
                    if (hasUnresolvedRoute(classMapping) || hasUnresolvedRoute(mapping)) {
                        variant.getTransportBinding().put("routeResolution", "UNRESOLVED_EXPRESSION");
                        variant.getTransportBinding().put("classRouteExpression", String.valueOf(routeExpression(classMapping)));
                        variant.getTransportBinding().put("methodRouteExpression", String.valueOf(routeExpression(mapping)));
                    }
                    variants.add(variant);
                }
            }
        }
        return variants;
    }

    private static List<String> routeValues(AnnotationExpr annotation) {
        List<String> values = new ArrayList<String>();
        com.github.javaparser.ast.expr.Expression expression = routeExpression(annotation);
        appendStringValues(expression, values);
        if (values.isEmpty()) {
            values.add(null);
        }
        return values;
    }

    private static boolean hasUnresolvedRoute(AnnotationExpr annotation) {
        com.github.javaparser.ast.expr.Expression expression = routeExpression(annotation);
        if (expression == null || expression instanceof StringLiteralExpr) {
            return false;
        }
        if (expression instanceof ArrayInitializerExpr) {
            for (com.github.javaparser.ast.expr.Expression item : ((ArrayInitializerExpr) expression).getValues()) {
                if (!(item instanceof StringLiteralExpr)) {
                    return true;
                }
            }
            return false;
        }
        return true;
    }

    private static com.github.javaparser.ast.expr.Expression routeExpression(AnnotationExpr annotation) {
        if (annotation instanceof SingleMemberAnnotationExpr) {
            return ((SingleMemberAnnotationExpr) annotation).getMemberValue();
        }
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if ("value".equals(pair.getNameAsString()) || "path".equals(pair.getNameAsString())) {
                    return pair.getValue();
                }
            }
        }
        return null;
    }

    private static void appendStringValues(com.github.javaparser.ast.expr.Expression expression, List<String> values) {
        if (expression instanceof StringLiteralExpr) {
            values.add(((StringLiteralExpr) expression).getValue());
        } else if (expression instanceof ArrayInitializerExpr) {
            for (com.github.javaparser.ast.expr.Expression item : ((ArrayInitializerExpr) expression).getValues()) {
                appendStringValues(item, values);
            }
        }
    }

    private static List<String> methodValues(AnnotationExpr annotation) {
        List<String> verbs = new ArrayList<String>();
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if ("method".equals(pair.getNameAsString())) {
                    List<com.github.javaparser.ast.expr.Expression> values = new ArrayList<com.github.javaparser.ast.expr.Expression>();
                    if (pair.getValue() instanceof ArrayInitializerExpr) {
                        values.addAll(((ArrayInitializerExpr) pair.getValue()).getValues());
                    } else {
                        values.add(pair.getValue());
                    }
                    for (com.github.javaparser.ast.expr.Expression value : values) {
                        String text = value.toString();
                        verbs.add(text.substring(text.lastIndexOf('.') + 1));
                    }
                }
            }
        }
        return verbs;
    }

    private static String annotationAttribute(AnnotationExpr annotation, String attribute) {
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if (attribute.equals(pair.getNameAsString())) {
                    return pair.getValue().toString();
                }
            }
        }
        return null;
    }

    private static EntryRecord buildRecord(MethodDeclaration method, String filePath, String className,
                                           String classFqn, String classRoutePrefix, boolean solonImport,
                                           boolean jaxrsImport, boolean servletClass, boolean strutsClass,
                                           boolean jfinalClass, boolean springXmlFormClass) {
        String methodName = method.getNameAsString();
        String httpMethod = null;
        String route = null;
        String framework = null;
        EntryRecord.EntryKind kind = null;

        // 1) Spring MVC 注解路由
        for (String mapping : SPRING_METHOD_MAPPINGS) {
            Optional<AnnotationExpr> ann = method.getAnnotationByName(mapping);
            if (!ann.isPresent()) {
                continue;
            }
            framework = "spring-mvc";
            kind = EntryRecord.EntryKind.ANNOTATION_ROUTE;
            route = annotationRouteValue(ann.get());
            if (mapping.endsWith("GetMapping")) {
                httpMethod = "GET";
            } else if (mapping.endsWith("PostMapping")) {
                httpMethod = "POST";
            } else if (mapping.endsWith("PutMapping")) {
                httpMethod = "PUT";
            } else if (mapping.endsWith("DeleteMapping")) {
                httpMethod = "DELETE";
            } else if (mapping.endsWith("PatchMapping")) {
                httpMethod = "PATCH";
            } else {
                httpMethod = requestMappingMethodAttr(ann.get());
            }
            break;
        }
        // 2) JAX-RS 动词 + @Path（import 门控）
        if (kind == null && jaxrsImport) {
            for (String verb : JAXRS_VERBS) {
                if (method.getAnnotationByName(verb).isPresent()) {
                    framework = "jaxrs";
                    kind = EntryRecord.EntryKind.ANNOTATION_ROUTE;
                    httpMethod = verb;
                    route = annotationRouteValue(method.getAnnotationByName("Path").orElse(null));
                    break;
                }
            }
            if (kind == null && method.getAnnotationByName("Path").isPresent()) {
                // 子资源定位器：@Path 无动词注解，仍是对外可达面
                framework = "jaxrs";
                kind = EntryRecord.EntryKind.ANNOTATION_ROUTE;
                route = annotationRouteValue(method.getAnnotationByName("Path").orElse(null));
            }
        }
        // 3) Solon @Mapping/动词（import 门控防 MapStruct 撞名）
        if (kind == null && solonImport) {
            Optional<AnnotationExpr> mapping = method.getAnnotationByName("Mapping");
            for (String verb : SOLON_VERBS) {
                Optional<AnnotationExpr> v = method.getAnnotationByName(verb);
                if (v.isPresent()) {
                    mapping = v;
                    httpMethod = verb.toUpperCase(Locale.ROOT);
                    break;
                }
            }
            if (mapping.isPresent()) {
                framework = "solon";
                kind = EntryRecord.EntryKind.ANNOTATION_ROUTE;
                route = annotationRouteValue(mapping.get());
            }
        }
        // 4) Servlet 动词方法
        if (kind == null && servletClass && SERVLET_VERB_METHODS.contains(methodName)) {
            framework = "servlet";
            kind = EntryRecord.EntryKind.SERVLET_VERB;
            httpMethod = servletVerbHttpMethod(methodName);
        }
        // 5) HttpServlet 子类公开非生命周期方法（过近似：管理面板类自定义入口）
        if (kind == null && servletClass && method.isPublic()
                && !method.isStatic() && !SERVLET_VERB_METHODS.contains(methodName)
                && !SERVLET_LIFECYCLE_METHODS.contains(methodName)
                && !isPropertyAccessor(methodName)) {
            framework = "servlet";
            kind = EntryRecord.EntryKind.SERVLET_PUBLIC;
        }
        // 6) Struts2 动作方法（公开非属性方法）
        if (kind == null && strutsClass && method.isPublic() && !isPropertyAccessor(methodName)) {
            framework = "struts2";
            kind = EntryRecord.EntryKind.STRUTS_ACTION;
        }
        // 7) Spring XML 表单控制器
        if (kind == null && springXmlFormClass && SPRING_XML_FORM_METHODS.contains(methodName)) {
            framework = "spring-xml";
            kind = EntryRecord.EntryKind.SPRING_XML_FORM;
        }
        // 8) Vert.x：RoutingContext 形参
        if (kind == null && hasParameterOfType(method, "RoutingContext")) {
            framework = "vertx";
            kind = EntryRecord.EntryKind.VERTX_HANDLER;
        }
        // 9) Netty：channelRead/messageReceived
        if (kind == null && NETTY_MESSAGE_METHODS.contains(methodName)
                && hasParameterOfType(method, "ChannelHandlerContext")) {
            framework = "netty";
            kind = EntryRecord.EntryKind.NETTY_HANDLER;
        }
        // 10) JFinal Controller 公开方法
        if (kind == null && jfinalClass && method.isPublic()) {
            framework = "jfinal";
            kind = EntryRecord.EntryKind.JFINAL_ACTION;
        }
        if (kind == null) {
            return null;
        }

        EntryRecord record = new EntryRecord();
        record.setFramework(framework);
        record.setEntryKind(kind);
        record.setHttpMethod(httpMethod);
        record.setRoute(joinRoute(classRoutePrefix, route));
        record.setClassName(className);
        record.setClassFqn(classFqn);
        record.setMethodName(methodName);
        record.setFilePath(filePath);
        if (method.getBegin().isPresent()) {
            record.setLine(method.getBegin().get().line);
        }
        record.setLogicalId(filePath + "#" + methodName + "#" + record.getLine());
        fillParamProfile(record, method, solonImport);
        record.setPriorityScore(score(record));
        return record;
    }

    private static void fillParamProfile(EntryRecord record, MethodDeclaration method, boolean solonImport) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerRoute = record.getRoute() != null ? record.getRoute().toLowerCase(Locale.ROOT) : "";
        String lowerMethod = record.getMethodName().toLowerCase(Locale.ROOT);
        String lowerClass = record.getClassName().toLowerCase(Locale.ROOT);
        profile.setAdminFlavored(lowerRoute.contains("admin") || lowerRoute.contains("manage")
                || lowerRoute.contains("console") || lowerMethod.contains("admin")
                || lowerClass.contains("admin") || lowerClass.contains("manage")
                || lowerClass.contains("console") || lowerClass.contains("backend"));
        boolean writeByHttp = record.getHttpMethod() != null
                && Arrays.asList("POST", "PUT", "DELETE", "PATCH").contains(record.getHttpMethod());
        profile.setWriteOperation(writeByHttp || isWriteOperationName(record.getMethodName()));
        for (Parameter param : method.getParameters()) {
            String name = param.getNameAsString();
            String lower = name.toLowerCase(Locale.ROOT);
            AnnotationExpr bindingAnnotation = null;
            for (String binding : WEB_BINDING_ANNOTATIONS) {
                java.util.Optional<AnnotationExpr> found = param.getAnnotationByName(binding);
                if (found.isPresent()) {
                    bindingAnnotation = found.get();
                    break;
                }
            }
            if (bindingAnnotation == null && solonImport && param.getAnnotationByName("Param").isPresent()) {
                bindingAnnotation = param.getAnnotationByName("Param").get();
            }
            if (bindingAnnotation == null) {
                // V2 参数事实：无 Web 绑定注解的复杂类型形参（DTO/POJO 按属性绑定）→ 参数键不可枚举
                if (!isScalarParamType(param)) {
                    profile.setObjectBoundParams(true);
                }
                continue;
            }
            profile.getInjectedParams().add(name);
            // V2：注解别名值（@RequestParam("file") / @RequestParam(name="file")）入清单——
            // 请求侧真实字段名可能与形参名不同
            String alias = annotationBindingAlias(bindingAnnotation);
            if (alias != null && !alias.isEmpty() && !alias.equals(name)
                    && !profile.getParamAliases().contains(alias)) {
                profile.getParamAliases().add(alias);
            }
            // 对象绑定注解（@RequestBody DTO / @ModelAttribute 表单对象 / @BeanParam 聚合）
            // → 请求参数键在 DTO 字段层，签名不可枚举 → 参数级校验不裁决
            if ("RequestBody".equals(bindingAnnotation.getNameAsString())
                    || "ModelAttribute".equals(bindingAnnotation.getNameAsString())
                    || "BeanParam".equals(bindingAnnotation.getNameAsString())) {
                profile.setObjectBoundParams(true);
            }
            boolean idLike = lower.equals("id") || lower.endsWith("id") || lower.endsWith("uid");
            if (idLike) {
                profile.setTakesExternalId(true);
            }
            // TODO-227 / W1：路径变量形参名入清单（纯事实；默认口径不计分，scoring-v2 消费）
            if ("PathVariable".equals(bindingAnnotation.getNameAsString())
                    || "PathParam".equals(bindingAnnotation.getNameAsString())) {
                if (!profile.getPathBoundParams().contains(name)) {
                    profile.getPathBoundParams().add(name);
                }
            }
            if (lower.contains("role") || lower.contains("authority") || lower.contains("priv")) {
                profile.setTakesRoleParam(true);
            }
        }
        profile.setParamFactsVersion(2);
    }

    /**
     * V2 参数事实辅助：形参是否标量绑定类型（primitives/包装类/String/MultipartFile/
     * Servlet API 对象）——非标量且无 Web 绑定注解的形参按 DTO 属性绑定，参数键不可枚举。
     * 参数化类型（List&lt;String&gt;/Map&lt;...&gt;）与数组一律按不可枚举处理（保守，
     * 只影响「参数级校验是否裁决」，不影响任何结论）。
     */
    private static boolean isScalarParamType(Parameter param) {
        String type = param.getType().asString();
        int generic = type.indexOf('<');
        if (generic >= 0) {
            type = type.substring(0, generic).trim();
        }
        if (type.endsWith("[]")) {
            return false;
        }
        String simple = type.contains(".")
                ? type.substring(type.lastIndexOf('.') + 1) : type;
        if (SCALAR_PARAM_TYPES.contains(simple)) {
            return true;
        }
        // MultipartFile/Servlet API 形态按后缀识别（import 前缀不定：javax/spring/jakarta）
        return simple.endsWith("MultipartFile") || simple.endsWith("HttpServletRequest")
                || simple.endsWith("HttpServletResponse") || simple.endsWith("HttpSession");
    }

    /** 标量绑定类型白名单（简单名；包装类与常用 Servlet/上下文对象）。 */
    private static final Set<String> SCALAR_PARAM_TYPES = new HashSet<String>(Arrays.asList(
            "String", "int", "long", "short", "byte", "char", "float", "double", "boolean",
            "Integer", "Long", "Short", "Byte", "Character", "Float", "Double", "Boolean",
            "Principal", "Locale", "InputStream", "OutputStream", "Reader", "Writer",
            "Model", "BindingResult", "Errors", "RedirectAttributes", "Authentication"));

    /** V2 参数事实辅助：绑定注解的别名值——@RequestParam("file") / @RequestParam(name="file")。 */
    private static String annotationBindingAlias(AnnotationExpr annotation) {
        if (annotation instanceof SingleMemberAnnotationExpr) {
            return firstStringLiteral(((SingleMemberAnnotationExpr) annotation).getMemberValue());
        }
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if ("value".equals(pair.getNameAsString()) || "name".equals(pair.getNameAsString())) {
                    return firstStringLiteral(pair.getValue());
                }
            }
        }
        return null;
    }

    private static int score(EntryRecord record) {
        EntryRecord.ParamProfile p = record.getParamProfile();
        return 1
                + (p.isAdminFlavored() ? 4 : 0)
                + (p.isTakesExternalId() ? 3 : 0)
                + (p.isTakesRoleParam() ? 3 : 0)
                + (p.isWriteOperation() ? 2 : 0);
    }

    // ------------------------------------------------------------------
    // 注解值与辅助
    // ------------------------------------------------------------------

    /** 提取路由注解的字符串值：@X("/a")、@X(value="/a")、@X({"/a","/b"}) 取首元素。 */
    private static String annotationRouteValue(AnnotationExpr annotation) {
        if (annotation == null) {
            return null;
        }
        if (annotation instanceof SingleMemberAnnotationExpr) {
            return firstStringLiteral(((SingleMemberAnnotationExpr) annotation).getMemberValue());
        }
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if ("value".equals(pair.getNameAsString()) || "path".equals(pair.getNameAsString())) {
                    return firstStringLiteral(pair.getValue());
                }
            }
        }
        return null;
    }

    /** @RequestMapping(method = RequestMethod.POST) → POST。 */
    private static String requestMappingMethodAttr(AnnotationExpr annotation) {
        if (annotation instanceof NormalAnnotationExpr) {
            for (MemberValuePair pair : ((NormalAnnotationExpr) annotation).getPairs()) {
                if ("method".equals(pair.getNameAsString())) {
                    String text = pair.getValue().toString();
                    int dot = text.lastIndexOf('.');
                    return dot >= 0 ? text.substring(dot + 1).toUpperCase(Locale.ROOT) : text.toUpperCase(Locale.ROOT);
                }
            }
        }
        return null;
    }

    private static String firstStringLiteral(com.github.javaparser.ast.expr.Expression expr) {
        if (expr instanceof StringLiteralExpr) {
            return ((StringLiteralExpr) expr).getValue();
        }
        if (expr instanceof ArrayInitializerExpr) {
            for (com.github.javaparser.ast.expr.Expression item : ((ArrayInitializerExpr) expr).getValues()) {
                String value = firstStringLiteral(item);
                if (value != null) {
                    return value;
                }
            }
        }
        return null;
    }

    private static String firstNonEmpty(String... values) {
        for (String value : values) {
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return null;
    }

    private static String joinRoute(String prefix, String value) {
        if (prefix == null || prefix.isEmpty()) {
            return value;
        }
        if (value == null || value.isEmpty()) {
            return prefix;
        }
        String left = prefix.endsWith("/") ? prefix.substring(0, prefix.length() - 1) : prefix;
        String right = value.startsWith("/") ? value : "/" + value;
        return left + right;
    }

    private static String baseName(ClassOrInterfaceType type) {
        return type.getName().getIdentifier();
    }

    private static boolean hasParameterOfType(MethodDeclaration method, String simpleTypeName) {
        for (Parameter param : method.getParameters()) {
            if (simpleTypeName.equals(param.getType().toString())) {
                return true;
            }
            // 泛型/数组/限定形态取基名再判一次（Handler<RoutingContext> 等不在本判定面）
            String typeText = param.getType().toString();
            int lt = typeText.indexOf('<');
            if (lt > 0 && simpleTypeName.equals(typeText.substring(0, lt).trim())) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasImportPrefix(Set<String> imports, String prefix) {
        for (String fqn : imports) {
            if (fqn.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPropertyAccessor(String methodName) {
        return methodName.startsWith("get") || methodName.startsWith("set") || methodName.startsWith("is");
    }

    private static boolean isWriteOperationName(String methodName) {
        String lower = methodName.toLowerCase(Locale.ROOT);
        // 读取访问器不算写（getAddress 里的 add 不应误标）
        if (lower.startsWith("get") || lower.startsWith("is") || lower.startsWith("query")
                || lower.startsWith("find") || lower.startsWith("list") || lower.startsWith("load")
                || lower.startsWith("fetch") || lower.startsWith("search")) {
            return false;
        }
        for (String token : WRITE_OPERATION_NAME_PREFIXES) {
            if (lower.contains(token)) {
                return true;
            }
        }
        return false;
    }

    private static String servletVerbHttpMethod(String methodName) {
        if ("doPost".equals(methodName)) {
            return "POST";
        }
        if ("doPut".equals(methodName)) {
            return "PUT";
        }
        if ("doDelete".equals(methodName)) {
            return "DELETE";
        }
        if ("doTrace".equals(methodName)) {
            return "TRACE";
        }
        if ("doHead".equals(methodName)) {
            return "HEAD";
        }
        if ("doOptions".equals(methodName)) {
            return "OPTIONS";
        }
        if ("doGet".equals(methodName)) {
            return "GET";
        }
        return null; // service：分派前态，动词未知
    }

    /**
     * 控制面入口提取（基准评测 v2 驱动，2026-10-31）：SecurityConfig / Filter /
     * Interceptor / DubboProvider——鉴权决策发生的位置，不提取则 Agent 无法巡检
     * 配置缺口（如 permitAll 覆盖管理面 / 过滤器只拦 GET / RPC 调用方角色未验）。
     */
    private static List<EntryRecord> extractControlPlaneEntries(CompilationUnit cu, String filePath) {
        List<EntryRecord> controlEntries = new ArrayList<EntryRecord>();
        for (ClassOrInterfaceDeclaration clazz : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            String className = clazz.getNameAsString();
            boolean isControlPlane = false;

            boolean hasConfiguration = hasAnnotationSimple(clazz, "Configuration");
            boolean securityNamed = className.toLowerCase(Locale.ROOT).contains("securityconfig")
                    || className.toLowerCase(Locale.ROOT).contains("securityconfiguration");
            if ((hasConfiguration && securityNamed) || hasSecurityFilterChainMethod(clazz)) {
                isControlPlane = true;
            }
            if (!isControlPlane) {
                for (ClassOrInterfaceType iface : clazz.getImplementedTypes()) {
                    if (CONTROL_PLANE_INTERFACE_MARKERS.contains(iface.getNameAsString())) {
                        isControlPlane = true;
                        break;
                    }
                }
            }
            if (!isControlPlane && hasAnnotationSimple(clazz, "DubboService")) {
                isControlPlane = true;
            }
            if (isControlPlane) {
                EntryRecord record = new EntryRecord();
                record.setFramework("control-plane");
                record.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED);
                record.setClassName(className);
                record.setMethodName(className);
                record.setFilePath(filePath);
                record.setLine(clazz.getBegin().map(pos -> pos.line).orElse(1));
                record.setLogicalId(filePath + "#" + className + "#" + record.getLine());
                record.getParamProfile().setAdminFlavored(true);
                record.getParamProfile().setMiddlewareShaped(true);
                record.setPriorityScore(5 + 4);
                controlEntries.add(record);
            }
        }
        return controlEntries;
    }

    private static boolean hasSecurityFilterChainMethod(ClassOrInterfaceDeclaration clazz) {
        for (MethodDeclaration method : clazz.getMethods()) {
            if (hasAnnotationSimple(method, "Bean")) {
                if (CONTROL_PLANE_CLASS_MARKERS.contains(method.getType().asString())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasAnnotationSimple(com.github.javaparser.ast.body.BodyDeclaration<?> node,
                                                String annotationName) {
        for (AnnotationExpr annotation : node.getAnnotations()) {
            if (annotation.getNameAsString().equals(annotationName)) {
                return true;
            }
        }
        return false;
    }

}
