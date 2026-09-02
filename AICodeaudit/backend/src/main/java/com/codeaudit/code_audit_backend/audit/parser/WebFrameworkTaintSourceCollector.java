package com.codeaudit.code_audit_backend.audit.parser;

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
            CompilationUnit cu = parseResult.getResult().get();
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

            collectFromAnnotatedParameters(md, importMap, out);
            collectFromImplicitHandlerParameters(md, importMap, out);
            if (md.getBody().isPresent()) {
                for (Statement stmt : md.getBody().get().getStatements()) {
                    visitStatement(stmt, out, localTypes, importMap);
                }
                // 接收者标记：若某方法调用的实参中内联了 Web 读取（如 dao.query(request.getParameter("id"))），
                // 将该调用的接收者对象变量也标记为污点源，防止追踪在「实参→方法」边处断路。
                // 场景：后续跳方法体直接将 Web 读取作为实参传给 Sink，不经过中间变量赋值。
                collectFromInlineWebArgReceivers(md, out, localTypes);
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
            Map<String, String> out, Map<String, String> localTypes) {
        for (MethodCallExpr mce : md.findAll(MethodCallExpr.class)) {
            boolean hasWebArg = false;
            for (Expression arg : mce.getArguments()) {
                if (expressionReadsWebInput(arg)) {
                    hasWebArg = true;
                    break;
                }
            }
            if (!hasWebArg) {
                continue;
            }
            String receiverName = resolveReceiverName(mce.getScope().orElse(null));
            if (receiverName != null) {
                String receiverType = localTypes.getOrDefault(receiverName, "java.lang.Object");
                out.put(receiverName, receiverType);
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

    private static void collectFromAnnotatedParameters(MethodDeclaration md, Map<String, String> importMap, Map<String, String> out) {
        for (Parameter param : md.getParameters()) {
            for (AnnotationExpr ann : param.getAnnotations()) {
                String simple = simpleName(ann.getNameAsString());
                if (WEB_BINDING_PARAM_ANNOTATIONS.contains(simple)) {
                    String type = resolveType(param.getType().asString(), importMap);
                    out.putIfAbsent(param.getNameAsString(), type);
                    break;
                }
            }
        }
    }

    private static void collectFromImplicitHandlerParameters(MethodDeclaration md,
            Map<String, String> importMap, Map<String, String> out) {
        if (!hasAnyAnnotation(md.getAnnotations(), WEB_HANDLER_METHOD_ANNOTATIONS)) {
            return;
        }
        for (Parameter param : md.getParameters()) {
            if (!param.getAnnotations().isEmpty()) {
                continue;
            }
            String type = resolveType(param.getType().asString(), importMap);
            if (isSimpleWebBindableType(type)) {
                out.putIfAbsent(param.getNameAsString(), type);
            }
        }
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

    private static void visitStatement(Statement stmt, Map<String, String> out, Map<String, String> variableTypes, Map<String, String> importMap) {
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
                    }
                }
            }
        } else if (stmt.isBlockStmt()) {
            for (Statement s : stmt.asBlockStmt().getStatements()) {
                visitStatement(s, out, variableTypes, importMap);
            }
        } else if (stmt.isIfStmt()) {
            IfStmt ifStmt = stmt.asIfStmt();
            if (ifStmt.getThenStmt().isBlockStmt()) {
                for (Statement s : ifStmt.getThenStmt().asBlockStmt().getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
                }
            } else {
                visitStatement(ifStmt.getThenStmt(), out, variableTypes, importMap);
            }
            if (ifStmt.getElseStmt().isPresent()) {
                Statement el = ifStmt.getElseStmt().get();
                if (el.isBlockStmt()) {
                    for (Statement s : el.asBlockStmt().getStatements()) {
                        visitStatement(s, out, variableTypes, importMap);
                    }
                } else if (el.isIfStmt()) {
                    visitStatement(el, out, variableTypes, importMap);
                } else {
                    visitStatement(el, out, variableTypes, importMap);
                }
            }
        } else if (stmt.isForStmt()) {
            ForStmt forStmt = stmt.asForStmt();
            if (forStmt.getBody().isBlockStmt()) {
                for (Statement s : forStmt.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
                }
            } else {
                visitStatement(forStmt.getBody(), out, variableTypes, importMap);
            }
        } else if (stmt.isForEachStmt()) {
            ForEachStmt fe = stmt.asForEachStmt();
            if (fe.getBody().isBlockStmt()) {
                for (Statement s : fe.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
                }
            } else {
                visitStatement(fe.getBody(), out, variableTypes, importMap);
            }
        } else if (stmt.isWhileStmt()) {
            WhileStmt w = stmt.asWhileStmt();
            if (w.getBody().isBlockStmt()) {
                for (Statement s : w.getBody().asBlockStmt().getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
                }
            } else {
                visitStatement(w.getBody(), out, variableTypes, importMap);
            }
        } else if (stmt.isTryStmt()) {
            TryStmt t = stmt.asTryStmt();
            for (Statement s : t.getTryBlock().getStatements()) {
                visitStatement(s, out, variableTypes, importMap);
            }
            for (CatchClause c : t.getCatchClauses()) {
                for (Statement s : c.getBody().getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
                }
            }
            t.getFinallyBlock().ifPresent(fb -> {
                for (Statement s : fb.getStatements()) {
                    visitStatement(s, out, variableTypes, importMap);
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
