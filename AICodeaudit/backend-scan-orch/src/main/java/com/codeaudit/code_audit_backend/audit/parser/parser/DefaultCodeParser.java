package com.codeaudit.code_audit_backend.audit.parser;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.codeaudit.code_audit_backend.audit.taint.CodeLocation;
import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.stmt.Statement;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;
import lombok.extern.slf4j.Slf4j;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 默认代码解析器实现
 */
@Slf4j
public class DefaultCodeParser implements CodeParser {
    /** java.lang 包下无需 import 即可使用的常见类（用于类名全限定解析） */
    private static final Set<String> JAVA_LANG_CLASSES = new HashSet<>(Arrays.asList(
        "String", "Integer", "Double", "Float", "Long", "Short", "Byte", "Character", "Boolean",
        "Object", "Class", "System", "Runtime", "Exception", "Throwable", "Error", "Thread",
        "Process", "StringBuilder", "StringBuffer", "Math",
        "StackTraceElement", "ThreadGroup", "ClassLoader", "SecurityManager"
    ));

    /** java.io 包下常用的 IO 类（在源码缺少 import 时可回退匹配） */
    private static final Set<String> JAVA_IO_CLASSES = new HashSet<>(Arrays.asList(
        "BufferedReader", "FileReader", "InputStreamReader", "OutputStreamWriter",
        "FileInputStream", "FileOutputStream", "BufferedInputStream", "BufferedOutputStream",
        "File", "InputStream", "OutputStream", "Reader", "Writer", "IOException"
    ));

    /**
     * 将简单类名解析为全限定名。
     * 查找顺序：importMap → java.lang → java.io → 原样返回
     */
    private static String resolveClassName(String simpleName, Map<String, String> importMap) {
        if (simpleName == null) return simpleName;
        // 已经是全限定名
        if (simpleName.contains(".")) return simpleName;
        // 1. importMap
        if (importMap != null) {
            String full = importMap.get(simpleName);
            if (full != null) return full;
        }
        // 2. java.lang
        if (JAVA_LANG_CLASSES.contains(simpleName)) return "java.lang." + simpleName;
        // 3. java.io
        if (JAVA_IO_CLASSES.contains(simpleName)) return "java.io." + simpleName;
        return simpleName;
    }

    static {

    }
    @Override
    public ParseResult parseSourceFile(String filePath) {
        log.info("Parsing source file: {}", filePath);
        try {
            byte[] bytes = Files.readAllBytes(Paths.get(filePath));
            String code = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
            return parseSourceCode(code);
        } catch (IOException e) {
            log.error("Failed to read source file: {}", filePath, e);
            return new ParseResult();
        }
    }

    @Override
    public ParseResult parseBytecodeFile(String filePath) {
        log.info("Parsing bytecode file: {}", filePath);
        try {
            byte[] bytes = Files.readAllBytes(Paths.get(filePath));
            return parseBytecode(bytes);
        } catch (IOException e) {
            log.error("Failed to read bytecode file: {}", filePath, e);
            return new ParseResult();
        }
    }

    @Override
    public ParseResult parseSourceCode(String code) {
        ParseResult result = new ParseResult();
        List<MethodInfo> methods = new ArrayList<>();
        List<FieldInfo> fields = new ArrayList<>();
        List<TaintSource> taintSources = new ArrayList<>();
        List<TaintVariable> variables = new ArrayList<>();

        // 解析类名
        String className = extractClassName(code);
        result.setClassName(className);

        // 解析字段
        parseFields(code, fields);

        // 解析方法
        parseMethods(code, methods, taintSources, variables);

        // 解析依赖关系
        Map<String, List<String>> dependencies = parseDependencies(code);

        result.setMethods(methods);
        result.setFields(fields);
        result.setTaintSources(taintSources);
        result.setVariables(variables);
        result.setDependencies(dependencies);

        return result;
    }

    @Override
    public ParseResult parseBytecode(byte[] bytecode) {
        ParseResult result = new ParseResult();
        List<MethodInfo> methods = new ArrayList<>();
        List<FieldInfo> fields = new ArrayList<>();
        List<TaintSource> taintSources = new ArrayList<>();
        List<TaintVariable> variables = new ArrayList<>();

        try {
            ClassReader classReader = new ClassReader(bytecode);
            ClassVisitor classVisitor = new BytecodeClassVisitor(Opcodes.ASM9, methods, fields, taintSources, variables);
            classReader.accept(classVisitor, ClassReader.EXPAND_FRAMES);

            // 提取类名
            String className = classReader.getClassName().replace('/', '.');
            result.setClassName(className);

        } catch (Exception e) {
            log.error("Failed to parse bytecode", e);
        }

        result.setMethods(methods);
        result.setFields(fields);
        result.setTaintSources(taintSources);
        result.setVariables(variables);

        return result;
    }

    @Override
    public List<String> getSupportedFileTypes() {
        return Arrays.asList("java", "class", "jar");
    }

    /**
     * 提取类名
     */
    private String extractClassName(String code) {
        try {
            // 使用JavaParser解析代码
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(code);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 获取包名
                    String packageName = cu.getPackageDeclaration().map(p -> p.getNameAsString()).orElse("");
                    // 获取类名
                    String className = cu.getTypes().get(0).getNameAsString();
                    // 组合包名和类名
                    if (!packageName.isEmpty()) {
                        return packageName + "." + className;
                    } else {
                        return className;
                    }
                }
            } else {
                log.warn("Failed to parse code with AST for extracting class name");
            }
        } catch (Exception e) {
            log.error("Error extracting class name with JavaParser", e);
        }
        
        return "UnknownClass";
    }

    /**
     * 解析字段
     */
    private void parseFields(String code, List<FieldInfo> fields) {
        try {
            // 使用JavaParser解析代码
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(code);

            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null) {
                    parseFieldsFromCu(cu, fields);
                }
            } else {
                log.warn("Failed to parse code with AST for parsing fields");
            }
        } catch (Exception e) {
            log.error("Error parsing fields with JavaParser", e);
        }
    }

    /** 从已解析的 CompilationUnit 提取字段表（供一次解析多方复用）。 */
    private static void parseFieldsFromCu(CompilationUnit cu, List<FieldInfo> fields) {
        try {
            // 提取导入信息
            Map<String, String> importMap = new HashMap<>();
            for (com.github.javaparser.ast.ImportDeclaration importDecl : cu.getImports()) {
                String importName = importDecl.getNameAsString();
                int lastDotIndex = importName.lastIndexOf('.');
                if (lastDotIndex != -1) {
                    String className = importName.substring(lastDotIndex + 1);
                    importMap.put(className, importName);
                }
            }

            // 定义八大基本类型
            Set<String> primitiveTypes = new HashSet<>(Arrays.asList(
                "byte", "short", "int", "long", "float", "double", "char", "boolean"
            ));

            // 遍历所有字段声明
            cu.accept(new VoidVisitorAdapter<Void>() {
                @Override
                public void visit(com.github.javaparser.ast.body.FieldDeclaration fd, Void arg) {
                    super.visit(fd, arg);

                    // 获取字段类型
                    String type = fd.getElementType().asString();
                    String fullType = type;

                    // 提取类型名（去掉泛型部分）
                    String typeName = type.split("<")[0].trim();

                    // 优先处理基本类型
                    if (!primitiveTypes.contains(typeName)) {
                        // 尝试从importMap中查找对应的完整类型名
                        String fullTypeName = importMap.get(typeName);
                        if (fullTypeName != null) {
                            fullType = type.replace(typeName, fullTypeName);
                        } else {
                            // 处理Java核心类（java.lang包下的类）
                            Set<String> javaLangClasses = new HashSet<>(Arrays.asList(
                                "String", "Integer", "Double", "Float", "Long", "Short", "Byte", "Character", "Boolean",
                                "Object", "Class", "System", "Runtime", "Exception", "Throwable", "Error", "Thread",
                                "BufferedReader", "FileReader", "InputStreamReader", "OutputStreamWriter",
                                "FileInputStream", "FileOutputStream", "BufferedInputStream", "BufferedOutputStream",
                                "File", "InputStream", "OutputStream", "Reader", "Writer", "IOException"
                            ));
                            if (javaLangClasses.contains(typeName)) {
                                fullType = type.replace(typeName, "java.lang." + typeName);
                            }
                        }
                    }

                    // 处理多个变量声明在同一行的情况
                    for (com.github.javaparser.ast.body.VariableDeclarator vd : fd.getVariables()) {
                        FieldInfo field = new FieldInfo();
                        field.setName(vd.getNameAsString());
                        field.setType(fullType);
                        field.setStatic(fd.isStatic());
                        field.setTainted(false); // 默认不是污点字段
                        fields.add(field);
                    }
                }
            }, null);
        } catch (Exception e) {
            log.error("Error parsing fields from CompilationUnit", e);
        }
    }



    /**
     * 解析方法
     */
    private void parseMethods(String code, List<MethodInfo> methods, List<TaintSource> taintSources, List<TaintVariable> variables) {
        try {
            // 使用JavaParser解析代码
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(code);

            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null) {
                    // 提取导入信息（使用局部变量，避免污染实例字段）
                    final Map<String, String> localImportMap = new HashMap<>();
                    for (com.github.javaparser.ast.ImportDeclaration importDecl : cu.getImports()) {
                        String importName = importDecl.getNameAsString();
                        int lastDotIndex = importName.lastIndexOf('.');
                        if (lastDotIndex != -1) {
                            String className = importName.substring(lastDotIndex + 1);
                            localImportMap.put(className, importName);
                        }
                    }

                    // 遍历所有方法声明与构造函数（构造函数登记为 <init>，供 JNI 补码）
                    cu.accept(new VoidVisitorAdapter<Void>() {
                        @Override
                        public void visit(MethodDeclaration md, Void arg) {
                            super.visit(md, arg);

                            MethodInfo method = new MethodInfo();
                            method.setName(md.getNameAsString());

                            // 处理返回类型
                            String returnType = md.getTypeAsString();
                            String fullReturnType = returnType;
                            String returnTypeName = returnType.split("<")[0].trim();
                            String fullReturnTypeName = localImportMap.get(returnTypeName);
                            if (fullReturnTypeName != null) {
                                fullReturnType = returnType.replace(returnTypeName, fullReturnTypeName);
                            } else {
                                fullReturnType = resolveClassName(returnTypeName, localImportMap) != returnTypeName
                                        ? returnType.replace(returnTypeName, resolveClassName(returnTypeName, localImportMap))
                                        : returnType;
                            }
                            method.setReturnType(fullReturnType);

                            method.setBody(md.getBody().map(b -> b.toString()).orElse(null));
                            method.setMethodBlock(md.toString());
                            method.setStartLine(md.getBegin().map(p -> p.line).orElse(1));
                            method.setEndLine(md.getEnd().map(p -> p.line).orElse(1));

                            method.setParameters(parseAstParameters(md.getParameters(), localImportMap));

                            // 生成方法签名
                            method.setSignature(generateMethodSignature(method));

                            // 分析方法体中的污点来源
                            analyzeMethodBody(method, taintSources, variables);

                            methods.add(method);
                        }

                        @Override
                        public void visit(ConstructorDeclaration cd, Void arg) {
                            super.visit(cd, arg);

                            MethodInfo method = new MethodInfo();
                            method.setName("<init>");
                            method.setReturnType("void");
                            method.setBody(cd.getBody() != null ? cd.getBody().toString() : null);
                            method.setMethodBlock(cd.toString());
                            method.setStartLine(cd.getBegin().map(p -> p.line).orElse(1));
                            method.setEndLine(cd.getEnd().map(p -> p.line).orElse(1));
                            method.setParameters(parseAstParameters(cd.getParameters(), localImportMap));
                            method.setSignature(generateMethodSignature(method));
                            analyzeMethodBody(method, taintSources, variables);
                            methods.add(method);
                        }
                    }, null);
                }
            } else {
                log.warn("Failed to parse code with AST for parsing methods");
            }
        } catch (Exception e) {
            log.error("Error parsing methods with JavaParser", e);
        }
    }
    


    /**
     * 从 AST 参数节点解析 ParameterInfo（方法与构造函数共用）。
     */
    private List<ParameterInfo> parseAstParameters(
            com.github.javaparser.ast.NodeList<Parameter> astParams,
            Map<String, String> localImportMap) {
        List<ParameterInfo> parameters = new ArrayList<>();
        if (astParams == null) {
            return parameters;
        }
        Set<String> primitiveTypes = new HashSet<>(Arrays.asList(
                "byte", "short", "int", "long", "float", "double", "char", "boolean"
        ));
        for (Parameter param : astParams) {
            ParameterInfo paramInfo = new ParameterInfo();
            String paramType = param.getType().asString();
            String fullParamType = paramType;
            String paramTypeName = paramType.split("<")[0].trim();
            if (!primitiveTypes.contains(paramTypeName)) {
                String resolved = resolveClassName(paramTypeName, localImportMap);
                if (!resolved.equals(paramTypeName)) {
                    fullParamType = paramType.replace(paramTypeName, resolved);
                }
            }
            paramInfo.setType(fullParamType);
            paramInfo.setName(param.getNameAsString());
            paramInfo.setTainted(false);
            parameters.add(paramInfo);
        }
        return parameters;
    }

    /**
     * 解析参数
     */
    private List<ParameterInfo> parseParameters(String paramString) {
        List<ParameterInfo> parameters = new ArrayList<>();
        if (paramString == null || paramString.trim().isEmpty()) {
            return parameters;
        }

        String[] paramTokens = paramString.split(",");
        for (String token : paramTokens) {
            token = token.trim();
            if (!token.isEmpty()) {
                String[] parts = token.split("\\s+");
                if (parts.length >= 2) {
                    ParameterInfo param = new ParameterInfo();
                    param.setType(parts[0]);
                    param.setName(parts[1]);
                    param.setTainted(false); // 默认不是污点参数
                    parameters.add(param);
                }
            }
        }

        return parameters;
    }

    /**
     * 生成方法签名
     */
    private String generateMethodSignature(MethodInfo method) {
        StringBuilder sb = new StringBuilder();
        sb.append(method.getReturnType()).append(" ").append(method.getName()).append("(");

        List<ParameterInfo> params = method.getParameters();
        for (int i = 0; i < params.size(); i++) {
            ParameterInfo param = params.get(i);
            sb.append(param.getType()).append(" ").append(param.getName());
            if (i < params.size() - 1) {
                sb.append(", ");
            }
        }

        sb.append(")");
        return sb.toString();
    }

    /**
     * 分析方法体中的污点来源
     */
    private void analyzeMethodBody(MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables) {
        String body = method.getBody();
        if (body == null) {
            return;
        }

        // 检测Spring Boot中获取参数的方法
        detectSpringBootParameters(method, body, taintSources, variables);

        // 检测其他污点来源
        // TODO: 扩展检测其他类型的污点来源
    }
    
    @Override
    public List<CodeParser.DataFlowRelation> analyzeDataFlow(MethodInfo method) {
        List<CodeParser.DataFlowRelation> dataFlowRelations = new ArrayList<>();
        String body = method.getBody();
        if (body == null) {
            return dataFlowRelations;
        }

        try {
            // 尝试从方法所属的类中提取导入信息
            // 注意：这里需要访问到完整的代码才能提取导入信息
            // 暂时使用空的importMap作为默认值
            Map<String, String> importMap = new HashMap<>();
            // 使用空的字段列表作为默认值
            List<CodeParser.FieldInfo> fields = new ArrayList<>();
            // 使用AST语法树分析数据流
            analyzeDataFlowWithAST(method, dataFlowRelations, importMap, fields);
        } catch (Exception e) {
            log.error("Error analyzing data flow with AST", e);
        }

        return dataFlowRelations;
    }
    
    /**
     * 使用AST语法树分析数据流
     */
    private void analyzeDataFlowWithAST(MethodInfo method, List<CodeParser.DataFlowRelation> dataFlowRelations, Map<String, String> importMap, List<CodeParser.FieldInfo> fields) {
        String body = method.getBody();
        if (body == null) {
            return;
        }
        
        // 构建方法参数列表
        StringBuilder paramsBuilder = new StringBuilder();
        List<ParameterInfo> parameters = method.getParameters();
        // 创建变量类型映射，用于存储变量名到类型的映射
        Map<String, String> variableTypes = new HashMap<>();
        // 添加方法参数到变量类型映射
        for (int i = 0; i < parameters.size(); i++) {
            ParameterInfo param = parameters.get(i);
            paramsBuilder.append(param.getType()).append(" " ).append(param.getName());
            if (i < parameters.size() - 1) {
                paramsBuilder.append(", ");
            }
            // 添加参数到变量类型映射
            variableTypes.put(param.getName(), param.getType());
        }
        
        // 添加字段到变量类型映射（作为缓存表）
        if (fields != null) {
            for (CodeParser.FieldInfo field : fields) {
                variableTypes.put(field.getName(), field.getType());
            }
        }
        
        // 构建完整的Java代码以便解析
        // 前缀占 2 行：第1行 = class 声明，第2行 = 方法签名+{，第3行起才是方法体。
        // 因此 Dummy 内部行号 dummyLine 对应原始行号 = dummyLine + method.getStartLine() - 2。
        // processStatement 统一通过 toRealLine(dummyLine, method) 完成换算。
        String fullCode = "public class Dummy {\n" +
                         "    public " + method.getReturnType() + " " + method.getName() + "(" + paramsBuilder.toString() + ") {\n" +
                         body + "\n" +
                         "    }\n" +
                         "}";
        
        try {
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 遍历所有类型声明
                    for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                        // 遍历所有成员
                        for (com.github.javaparser.ast.body.BodyDeclaration<?> member : typeDecl.getMembers()) {
                            if (member.isMethodDeclaration()) {
                                com.github.javaparser.ast.body.MethodDeclaration md = member.asMethodDeclaration();
                                if (md.getBody().isPresent()) {
                                    // 第四轮能力提升：常量条件折叠——在克隆体上剪枝（定分支 if/三元
                                    // 只保留命中支），原树与共享实例状态零触碰；失败退回原始方法体
                                    com.github.javaparser.ast.stmt.BlockStmt walkBody = md.getBody().get();
                                    try {
                                        com.github.javaparser.ast.stmt.BlockStmt prunedBody = walkBody.clone();
                                        pruneConstantConditions(prunedBody);
                                        walkBody = prunedBody;
                                    } catch (Exception foldError) {
                                        log.debug("常量条件折叠失败（退回原始方法体）: {}", foldError.getMessage());
                                    }
                                    // 遍历方法体中的所有语句
                                    for (com.github.javaparser.ast.stmt.Statement stmt : walkBody.getStatements()) {
                                        processStatement(stmt, method, dataFlowRelations, importMap, variableTypes);
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                log.warn("Failed to parse method body with AST");
            }
        } catch (Exception e) {
            log.error("Error analyzing data flow with AST", e);
        }
    }
    
    /**
     * 使用AST语法树分析数据流，带导入信息
     */
    public List<CodeParser.DataFlowRelation> analyzeDataFlow(MethodInfo method, String fullCode) {
        List<CodeParser.DataFlowRelation> dataFlowRelations = new ArrayList<>();
        String body = method.getBody();
        if (body == null) {
            return dataFlowRelations;
        }

        try {
            // 同一类的多个方法会逐条进入污点数据流分析：导入表与字段只随源码变化，
            // 按源码哈希取一次解析上下文（含解析失败的结果），避免每方法两遍全类 AST 解析——
            // 依赖反编译源码动辄数 MB，逐方法全量解析会让污点阶段远超任务超时预算
            ClassAnalysisContext context = analysisContextCache.get(
                    sha256Hex(fullCode), key -> buildAnalysisContext(fullCode));
            // 使用AST语法树分析数据流
            analyzeDataFlowWithAST(method, dataFlowRelations, context.importMap, context.fields);
        } catch (Exception e) {
            log.error("Error analyzing data flow with AST", e);
        }

        return dataFlowRelations;
    }

    /** 每源码一份的解析上下文：导入表（正则）+ 字段表 + 一次 AST 解析的 CompilationUnit（供复用）。 */
    private static final class ClassAnalysisContext {
        final int sourceLength;
        final Map<String, String> importMap;
        final List<CodeParser.FieldInfo> fields;
        /** 解析失败或源码超限跳过时为 null；只读遍历，跨方法/线程不做变更。 */
        final CompilationUnit cu;

        ClassAnalysisContext(int sourceLength, Map<String, String> importMap,
                List<CodeParser.FieldInfo> fields, CompilationUnit cu) {
            this.sourceLength = sourceLength;
            this.importMap = importMap;
            this.fields = fields;
            this.cu = cu;
        }
    }

    /**
     * 超过该长度的源码跳过全文件 AST 解析（字段/Web 污点源降级为空，方法体分析不受影响）——
     * 反编译出的巨型类单次解析+校验就要分钟级，是污点阶段的主要时间黑洞。
     */
    static final int MAX_FULL_PARSE_SOURCE_CHARS = 2 * 1024 * 1024;

    /** 实例被多处 new（CPGFlowService 等），缓存必须 static 才能跨实例复用。 */
    private static final com.github.benmanes.caffeine.cache.Cache<String, ClassAnalysisContext>
            analysisContextCache = com.github.benmanes.caffeine.cache.Caffeine.newBuilder()
            // CompilationUnit 常驻内存约为源码的 10~20 倍，按 16 倍计权防止缓存拖垮堆
            .maximumWeight(64L * 1024L * 1024L)
            .weigher((String key, ClassAnalysisContext value) ->
                    value.cu != null ? value.sourceLength * 16 : value.sourceLength)
            .expireAfterAccess(10, java.util.concurrent.TimeUnit.MINUTES)
            .build();

    private ClassAnalysisContext buildAnalysisContext(String code) {
        Map<String, String> importMap = extractImportMap(code);
        if (code.length() > MAX_FULL_PARSE_SOURCE_CHARS) {
            log.warn("源码超过 {} 字符，跳过全文件 AST 解析（字段/Web 污点源降级），len={}",
                    MAX_FULL_PARSE_SOURCE_CHARS, code.length());
            return new ClassAnalysisContext(code.length(), importMap,
                    new ArrayList<CodeParser.FieldInfo>(), null);
        }
        CompilationUnit cu = null;
        List<CodeParser.FieldInfo> fields = new ArrayList<>();
        try {
            com.github.javaparser.ParseResult<CompilationUnit> parseResult =
                    JavaParsers.light().parse(code);
            if (parseResult.isSuccessful()) {
                cu = parseResult.getResult().orElse(null);
            } else {
                log.warn("Failed to parse code for analysis context");
            }
        } catch (Exception e) {
            log.error("Error parsing code for analysis context", e);
        }
        if (cu != null) {
            parseFieldsFromCu(cu, fields);
        }
        return new ClassAnalysisContext(code.length(), importMap, fields, cu);
    }

    private static String sha256Hex(String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            // SHA-256 必存在；兜底退化为长度哈希（仅影响缓存命中，不影响正确性）
            return Integer.toHexString(text.hashCode()) + ":" + text.length();
        }
    }

    @Override
    public Map<String, String> collectWebInputTaintSources(MethodInfo method, String fullCode) {
        // 与 analyzeDataFlow 共用同一份解析上下文：避免每方法再对全类源码做一次 AST 解析
        if (fullCode == null || method == null) {
            return new HashMap<>();
        }
        ClassAnalysisContext context = analysisContextCache.get(
                sha256Hex(fullCode), key -> buildAnalysisContext(fullCode));
        if (context == null || context.cu == null) {
            return new HashMap<>();
        }
        return WebFrameworkTaintSourceCollector.collect(method, context.cu);
    }

    @Override
    public java.util.Set<String> collectWebInputTaintSourceCategories(MethodInfo method, String fullCode) {
        // TODO-138：与 collectWebInputTaintSources 同一识别口径，仅多收集细档类别
        if (fullCode == null || method == null) {
            return new java.util.LinkedHashSet<>();
        }
        return WebFrameworkTaintSourceCollector.collectCategories(method, fullCode);
    }

    @Override
    public java.util.Set<String> collectSourceApiEvidence(MethodInfo method, String fullCode) {
        // 源 API 证据（sourceRequired 规则闸门用）：与污点源识别同一 AST 缓存上下文
        if (fullCode == null || method == null) {
            return new java.util.LinkedHashSet<>();
        }
        ClassAnalysisContext context = analysisContextCache.get(
                sha256Hex(fullCode), key -> buildAnalysisContext(fullCode));
        if (context == null || context.cu == null) {
            return new java.util.LinkedHashSet<>();
        }
        return WebFrameworkTaintSourceCollector.collectSourceApiEvidence(method, context.cu);
    }
    
    /**
     * 从完整代码中提取导入信息。
     * 行级正则扫描：import 语句是行首关键字语法，无需为此做全文件 AST 解析
     * （依赖反编译源码体积大，逐方法全量解析是污点阶段的性能悬崖）。
     */
    private Map<String, String> extractImportMap(String code) {
        Map<String, String> importMap = new HashMap<>();

        try {
            java.util.regex.Matcher matcher = IMPORT_LINE_PATTERN.matcher(code);
            while (matcher.find()) {
                String importName = matcher.group(2);
                int lastDotIndex = importName.lastIndexOf('.');
                if (lastDotIndex != -1) {
                    String className = importName.substring(lastDotIndex + 1);
                    importMap.put(className, importName);
                }
            }
        } catch (Exception e) {
            log.error("Error extracting imports by line scan", e);
        }

        return importMap;
    }

    /** {@code import [static] a.b.C;} / {@code import a.b.*;}（MULTILINE 行首匹配）。 */
    private static final java.util.regex.Pattern IMPORT_LINE_PATTERN = java.util.regex.Pattern.compile(
            "^[ \\t]*import[ \\t]+(static[ \\t]+)?([A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*(?:\\.\\*)?)[ \\t]*;",
            java.util.regex.Pattern.MULTILINE);
    
    /**
     * D-II 修复：将 Dummy 类内部的相对行号转换为原始源码行号。
     * Dummy 包装结构：
     *   Line 1: public class Dummy {
     *   Line 2:     public RetType method(params) {
     *   Line 3+:    [方法体，对应原始 startLine+1, startLine+2, ...]
     * 因此 realLine = dummyLine + method.getStartLine() - 2
     */
    private static int toRealLine(int dummyLine, MethodInfo method) {
        return dummyLine >= 3 ? dummyLine + method.getStartLine() - 2 : method.getStartLine();
    }

    /**
     * 处理单个语句，分析其中的数据流
     */
    private void processStatement(com.github.javaparser.ast.stmt.Statement stmt, MethodInfo method, List<CodeParser.DataFlowRelation> dataFlowRelations, Map<String, String> importMap, Map<String, String> variableTypes) {
        // 处理表达式语句
        if (stmt.isExpressionStmt()) {
            com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
            com.github.javaparser.ast.expr.Expression expr = exprStmt.getExpression();
            
            // 处理变量声明表达式
            if (expr.isVariableDeclarationExpr()) {
                com.github.javaparser.ast.expr.VariableDeclarationExpr varDeclExpr = expr.asVariableDeclarationExpr();
                String varType = varDeclExpr.getElementType().asString();
                // 尝试从importMap中查找对应的完整类型名（含 java.lang / java.io 正确映射）
                if (importMap != null) {
                    String typeName = varType.split("<")[0].trim();
                    String resolvedTypeName = resolveClassName(typeName, importMap);
                    if (!resolvedTypeName.equals(typeName)) {
                        varType = varType.replace(typeName, resolvedTypeName);
                    }
                }
                for (com.github.javaparser.ast.body.VariableDeclarator varDecl : varDeclExpr.getVariables()) {
                    if (varDecl.getInitializer().isPresent()) {
                        com.github.javaparser.ast.expr.Expression initExpr = varDecl.getInitializer().get();
                        String varName = varDecl.getNameAsString();
                        // 始终显示变量类型
                        String varDisplay = varType + " " + varName;
                        int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                        
                        // 添加变量到类型映射
                        variableTypes.put(varName, varType);
                        
                        // 处理方法调用
                        if (initExpr.isMethodCallExpr()) {
                            processMethodCall(initExpr.asMethodCallExpr(), varDisplay, method, dataFlowRelations, stmt, importMap, variableTypes);
                        }
                        // 处理变量引用
                        else if (initExpr.isNameExpr()) {
                            String sourceVar = initExpr.asNameExpr().getNameAsString();
                            // 检查源变量是否在映射中，如果在则显示类型
                            String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                            CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                            relation.setSourceVariable(sourceDisplay);
                            relation.setTargetVariable(varDisplay);
                            relation.setLine(line);
                            dataFlowRelations.add(relation);
                        }
                        // 处理new表达式
                        else if (initExpr.isObjectCreationExpr()) {
                            com.github.javaparser.ast.expr.ObjectCreationExpr objectCreationExpr = initExpr.asObjectCreationExpr();
                            // 提取构造函数的类型
                            String constructorType = objectCreationExpr.getType().asString();
                            // 尝试从importMap中查找对应的完整类型名（含 java.lang / java.io 正确映射）
                            if (importMap != null) {
                                String typeName = constructorType.split("<")[0].trim();
                                String resolvedTypeName = resolveClassName(typeName, importMap);
                                if (!resolvedTypeName.equals(typeName)) {
                                    constructorType = constructorType.replace(typeName, resolvedTypeName);
                                }
                            }
                            // 创建从构造函数调用到目标变量的数据流关系
                            CodeParser.DataFlowRelation constructorRelation = new CodeParser.DataFlowRelation();
                            constructorRelation.setSourceVariable("[method]" + constructorType.trim() + ".<init>");
                            constructorRelation.setTargetVariable(varDisplay);
                            constructorRelation.setLine(line);
                            dataFlowRelations.add(constructorRelation);
                            
                            // 提取构造函数参数中的变量
                            // 修复：参数应流向 [method]ConstructorType.<init>，而非直接流向 varDisplay。
                            // 与嵌套构造函数的处理保持一致：arg → [method].<init> → varDisplay，
                            // 使污点追踪能识别"commands 进入 ProcessBuilder.<init>"这条关系。
                            String constructorInitTarget = "[method]" + constructorType.trim() + ".<init>";
                            List<com.github.javaparser.ast.expr.Expression> constructorArgs =
                                    objectCreationExpr.getArguments();
                            for (int argIdx = 0; argIdx < constructorArgs.size(); argIdx++) {
                                com.github.javaparser.ast.expr.Expression argExpr = constructorArgs.get(argIdx);
                                if (argExpr.isNameExpr()) {
                                    String sourceVar = argExpr.asNameExpr().getNameAsString();
                                    // 检查源变量是否在映射中，如果在则显示类型
                                    String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                                    CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                    relation.setSourceVariable(sourceDisplay);
                                    relation.setTargetVariable(constructorInitTarget);
                                    relation.setLine(line);
                                    relation.setArgIndex(argIdx);  // 构造器参数索引（修复 File 包装漏报）
                                    dataFlowRelations.add(relation);
                                } else if (argExpr.isMethodCallExpr()) {
                                    com.github.javaparser.ast.expr.MethodCallExpr nestedMethodCall = argExpr.asMethodCallExpr();
                                    processMethodCall(nestedMethodCall, null, method, dataFlowRelations, stmt, importMap, variableTypes);
                                    String nestedMethodWithClass = getMethodCallString(nestedMethodCall, importMap, variableTypes);
                                    CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                    relation.setSourceVariable(nestedMethodWithClass);
                                    relation.setTargetVariable(constructorInitTarget);
                                    relation.setLine(line);
                                    relation.setArgIndex(argIdx);
                                    dataFlowRelations.add(relation);
                                    // D-new4: 传递闭包修复 — 提取嵌套方法调用中所有叶子变量，直接连接到构造函数。
                                    // 例：new ProcessBuilder(Arrays.asList(command.split(" "))) 中
                                    // 生成 command → [method]ProcessBuilder.<init> 的直接关系。
                                    for (String leafVar : extractVariablesFromExpression(argExpr)) {
                                        String leafDisplay = (variableTypes != null && variableTypes.containsKey(leafVar))
                                                ? variableTypes.get(leafVar) + " " + leafVar : leafVar;
                                        CodeParser.DataFlowRelation leafRelation = new CodeParser.DataFlowRelation();
                                        leafRelation.setSourceVariable(leafDisplay);
                                        leafRelation.setTargetVariable(constructorInitTarget);
                                        leafRelation.setLine(line);
                                        leafRelation.setArgIndex(argIdx);
                                        dataFlowRelations.add(leafRelation);
                                    }
                                } else if (argExpr.isObjectCreationExpr()) {
                                    // 处理嵌套的对象创建表达式，如 new BufferedReader(new FileReader(filePath))
                                    com.github.javaparser.ast.expr.ObjectCreationExpr nestedObjectCreation = argExpr.asObjectCreationExpr();
                                    String nestedConstructorType = nestedObjectCreation.getType().asString();
                                    // 尝试从importMap中查找对应的完整类型名
                                    if (importMap != null) {
                                        String nestedTypeName = nestedConstructorType.split("<")[0].trim();
                                        String resolvedNestedType = resolveClassName(nestedTypeName, importMap);
                                        if (!resolvedNestedType.equals(nestedTypeName)) {
                                            nestedConstructorType = nestedConstructorType.replace(nestedTypeName, resolvedNestedType);
                                        }
                                    }
                                    // 创建从嵌套构造函数调用到目标变量的数据流关系
                                    CodeParser.DataFlowRelation nestedConstructorRelation = new CodeParser.DataFlowRelation();
                                    nestedConstructorRelation.setSourceVariable("[method]" + nestedConstructorType + ".<init>");
                                    nestedConstructorRelation.setTargetVariable(varDisplay);
                                    nestedConstructorRelation.setLine(line);
                                    dataFlowRelations.add(nestedConstructorRelation);
                                    
                                    // 递归处理嵌套对象创建表达式的参数
                                    List<com.github.javaparser.ast.expr.Expression> nestedArgs =
                                            nestedObjectCreation.getArguments();
                                    for (int nestedArgIdx = 0; nestedArgIdx < nestedArgs.size(); nestedArgIdx++) {
                                        com.github.javaparser.ast.expr.Expression nestedArgExpr = nestedArgs.get(nestedArgIdx);
                                        if (nestedArgExpr.isNameExpr()) {
                                            String sourceVar = nestedArgExpr.asNameExpr().getNameAsString();
                                            String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                                            CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                            relation.setSourceVariable(sourceDisplay);
                                            relation.setTargetVariable("[method]" + nestedConstructorType + ".<init>");
                                            relation.setLine(line);
                                            relation.setArgIndex(nestedArgIdx);
                                            dataFlowRelations.add(relation);
                                        } else if (nestedArgExpr.isMethodCallExpr()) {
                                            com.github.javaparser.ast.expr.MethodCallExpr nestedMethodCall = nestedArgExpr.asMethodCallExpr();
                                            processMethodCall(nestedMethodCall, null, method, dataFlowRelations, stmt, importMap, variableTypes);
                                            String nestedMethodWithClass = getMethodCallString(nestedMethodCall, importMap, variableTypes);
                                            CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                            relation.setSourceVariable(nestedMethodWithClass);
                                            relation.setTargetVariable("[method]" + nestedConstructorType + ".<init>");
                                            relation.setLine(line);
                                            relation.setArgIndex(nestedArgIdx);
                                            dataFlowRelations.add(relation);
                                        } else {
                                            List<String> sourceVars = extractVariablesFromExpression(nestedArgExpr);
                                            for (String sourceVar : sourceVars) {
                                                String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                                                CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                                relation.setSourceVariable(sourceDisplay);
                                                relation.setTargetVariable("[method]" + nestedConstructorType + ".<init>");
                                                relation.setLine(line);
                                                relation.setArgIndex(nestedArgIdx);
                                                dataFlowRelations.add(relation);
                                            }
                                        }
                                    }
                                } else {
                                    List<String> sourceVars = extractVariablesFromExpression(argExpr);
                                    for (String sourceVar : sourceVars) {
                                        // 检查源变量是否在映射中，如果在则显示类型
                                        String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                                        CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                        relation.setSourceVariable(sourceDisplay);
                                        relation.setTargetVariable(constructorInitTarget);
                                        relation.setLine(line);
                                        relation.setArgIndex(argIdx);
                                        dataFlowRelations.add(relation);
                                    }
                                }
                            }
                        }
                        // 处理其他表达式
                        else {
                            // 提取表达式中的所有变量
                            List<String> sourceVars = extractVariablesFromExpression(initExpr);
                            for (String sourceVar : sourceVars) {
                                // 检查源变量是否在映射中，如果在则显示类型
                                String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                                CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                                relation.setSourceVariable(sourceDisplay);
                                relation.setTargetVariable(varDisplay);
                                relation.setLine(line);
                                dataFlowRelations.add(relation);
                            }
                        }
                    }
                }
            } else {
                // 处理其他表达式
                processExpression(expr, method, dataFlowRelations, stmt, importMap, variableTypes);
            }
        }
        // 处理return语句
        else if (stmt.isReturnStmt()) {
            com.github.javaparser.ast.stmt.ReturnStmt returnStmt = stmt.asReturnStmt();
            if (returnStmt.getExpression().isPresent()) {
                com.github.javaparser.ast.expr.Expression returnExpr = returnStmt.getExpression().get();
                int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                
                if (returnExpr.isMethodCallExpr()) {
                    com.github.javaparser.ast.expr.MethodCallExpr methodCall = returnExpr.asMethodCallExpr();
                    processMethodCall(methodCall, null, method, dataFlowRelations, stmt, importMap, variableTypes);
                    String methodWithClass = getMethodCallString(methodCall, importMap, variableTypes);
                    CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                    relation.setSourceVariable(methodWithClass);
                    relation.setTargetVariable("return");
                    relation.setLine(line);
                    dataFlowRelations.add(relation);
                } else if (returnExpr.isNameExpr()) {
                    String sourceVar = returnExpr.asNameExpr().getNameAsString();
                    // 检查变量是否在映射中，如果在则显示类型
                    String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                    CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                    relation.setSourceVariable(sourceDisplay);
                    relation.setTargetVariable("return");
                    relation.setLine(line);
                    dataFlowRelations.add(relation);
                } else {
                    List<String> sourceVars = extractVariablesFromExpression(returnExpr);
                    for (String sourceVar : sourceVars) {
                        // 检查变量是否在映射中，如果在则显示类型
                        String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                        CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                        relation.setSourceVariable(sourceDisplay);
                        relation.setTargetVariable("return");
                        relation.setLine(line);
                        dataFlowRelations.add(relation);
                    }
                }
            }
        }
        // 处理try语句
        else if (stmt.isTryStmt()) {
            com.github.javaparser.ast.stmt.TryStmt tryStmt = stmt.asTryStmt();
            // 处理try块
            processBlockStmt(tryStmt.getTryBlock(), method, dataFlowRelations, importMap, variableTypes);
            // 处理catch块
            for (com.github.javaparser.ast.stmt.CatchClause catchClause : tryStmt.getCatchClauses()) {
                // 处理catch块的参数（异常变量）
                com.github.javaparser.ast.body.Parameter parameter = catchClause.getParameter();
                String paramType = parameter.getType().asString();
                String paramName = parameter.getNameAsString();
                
                // 尝试从importMap中查找对应的完整类型名（含 java.lang / java.io 正确映射）
                if (importMap != null) {
                    String typeName = paramType.split("<")[0].trim();
                    String resolvedTypeName = resolveClassName(typeName, importMap);
                    if (!resolvedTypeName.equals(typeName)) {
                        paramType = paramType.replace(typeName, resolvedTypeName);
                    }
                }

                // 添加异常变量到类型映射
                variableTypes.put(paramName, paramType);
                
                // 处理catch块的主体
                processBlockStmt(catchClause.getBody(), method, dataFlowRelations, importMap, variableTypes);
            }
            // 处理finally块
            if (tryStmt.getFinallyBlock().isPresent()) {
                processBlockStmt(tryStmt.getFinallyBlock().get(), method, dataFlowRelations, importMap, variableTypes);
            }
        }
        // 处理其他类型的语句
        else if (stmt.isIfStmt()) {
            com.github.javaparser.ast.stmt.IfStmt ifStmt = stmt.asIfStmt();
            processExpression(ifStmt.getCondition(), method, dataFlowRelations, stmt, importMap, variableTypes);
            if (ifStmt.getThenStmt().isBlockStmt()) {
                processBlockStmt(ifStmt.getThenStmt().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
            } else {
                processStatement(ifStmt.getThenStmt(), method, dataFlowRelations, importMap, variableTypes);
            }
            if (ifStmt.getElseStmt().isPresent()) {
                if (ifStmt.getElseStmt().get().isBlockStmt()) {
                    processBlockStmt(ifStmt.getElseStmt().get().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
                } else {
                    processStatement(ifStmt.getElseStmt().get(), method, dataFlowRelations, importMap, variableTypes);
                }
            }
        }
        else if (stmt.isForStmt()) {
            com.github.javaparser.ast.stmt.ForStmt forStmt = stmt.asForStmt();
            for (com.github.javaparser.ast.expr.Expression expr : forStmt.getInitialization()) {
                processExpression(expr, method, dataFlowRelations, stmt, importMap, variableTypes);
            }
            if (forStmt.getCompare().isPresent()) {
                processExpression(forStmt.getCompare().get(), method, dataFlowRelations, stmt, importMap, variableTypes);
            }
            for (com.github.javaparser.ast.expr.Expression expr : forStmt.getUpdate()) {
                processExpression(expr, method, dataFlowRelations, stmt, importMap, variableTypes);
            }
            if (forStmt.getBody().isBlockStmt()) {
                processBlockStmt(forStmt.getBody().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
            } else {
                processStatement(forStmt.getBody(), method, dataFlowRelations, importMap, variableTypes);
            }
        }
        else if (stmt.isWhileStmt()) {
            com.github.javaparser.ast.stmt.WhileStmt whileStmt = stmt.asWhileStmt();
            processExpression(whileStmt.getCondition(), method, dataFlowRelations, stmt, importMap, variableTypes);
            if (whileStmt.getBody().isBlockStmt()) {
                processBlockStmt(whileStmt.getBody().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
            } else {
                processStatement(whileStmt.getBody(), method, dataFlowRelations, importMap, variableTypes);
            }
        }
        else if (stmt.isDoStmt()) {
            com.github.javaparser.ast.stmt.DoStmt doStmt = stmt.asDoStmt();
            if (doStmt.getBody().isBlockStmt()) {
                processBlockStmt(doStmt.getBody().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
            } else {
                processStatement(doStmt.getBody(), method, dataFlowRelations, importMap, variableTypes);
            }
            processExpression(doStmt.getCondition(), method, dataFlowRelations, stmt, importMap, variableTypes);
        }
        else if (stmt.isForEachStmt()) {
            com.github.javaparser.ast.stmt.ForEachStmt foreachStmt = stmt.asForEachStmt();
            // 处理循环变量
            com.github.javaparser.ast.expr.VariableDeclarationExpr varDeclExpr = foreachStmt.getVariable();
            for (com.github.javaparser.ast.body.VariableDeclarator varDecl : varDeclExpr.getVariables()) {
                String varType = varDeclExpr.getElementType().asString();
                String varName = varDecl.getNameAsString();
                
                // 尝试从importMap中查找对应的完整类型名
                if (importMap != null) {
                    // 提取类型名（去掉泛型部分）
                    String typeName = varType.split("<")[0].trim();
                    // 尝试从importMap中查找
                    String fullTypeName = importMap.get(typeName);
                    if (fullTypeName != null) {
                        // 如果找到完整类型名，替换掉原来的类型名
                        varType = varType.replace(typeName, fullTypeName);
                    } else {
                        // 处理Java核心类（java.lang包下的类）
                        Set<String> javaLangClasses = new HashSet<>(Arrays.asList(
                            "String", "Integer", "Double", "Float", "Long", "Short", "Byte", "Character", "Boolean",
                            "Object", "Class", "System", "Runtime", "Exception", "Throwable", "Error", "Thread",
                            "Process", "StringBuilder", "StringBuffer", "Math", "System", "Runtime", "Thread",
                            "StackTraceElement", "ThreadGroup", "ClassLoader", "SecurityManager",
                            "BufferedReader", "FileReader", "InputStreamReader", "OutputStreamWriter",
                            "FileInputStream", "FileOutputStream", "BufferedInputStream", "BufferedOutputStream",
                            "File", "InputStream", "OutputStream", "Reader", "Writer", "IOException"
                        ));
                        if (javaLangClasses.contains(typeName)) {
                            varType = varType.replace(typeName, "java.lang." + typeName);
                        }
                    }
                }
                
                // 添加循环变量到类型映射
                variableTypes.put(varName, varType);
            }

            // 第四轮能力提升：迭代集合 → 循环变量的数据流关系。for (Cookie c : cookies)
            // 此前不生成 cookies→c 关系——循环变量承接集合元素污点的链路结构性断链
            // （如 cookie 数组迭代后 c.getValue() 恒判干净）。保守整组语义，与 D-III 数组写侧口径一致。
            for (com.github.javaparser.ast.body.VariableDeclarator varDecl : varDeclExpr.getVariables()) {
                String loopVarName = varDecl.getNameAsString();
                int iterLine = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                for (String iterVar : extractVariablesFromExpression(foreachStmt.getIterable())) {
                    String iterDisplay = variableTypes.containsKey(iterVar)
                            ? variableTypes.get(iterVar) + " " + iterVar : iterVar;
                    String loopDisplay = variableTypes.containsKey(loopVarName)
                            ? variableTypes.get(loopVarName) + " " + loopVarName : loopVarName;
                    CodeParser.DataFlowRelation elementRelation = new CodeParser.DataFlowRelation();
                    elementRelation.setSourceVariable(iterDisplay);
                    elementRelation.setTargetVariable(loopDisplay);
                    elementRelation.setLine(iterLine);
                    dataFlowRelations.add(elementRelation);
                }
            }

            // 处理循环表达式（集合或数组）
            processExpression(foreachStmt.getIterable(), method, dataFlowRelations, stmt, importMap, variableTypes);
            
            // 处理循环体
            if (foreachStmt.getBody().isBlockStmt()) {
                processBlockStmt(foreachStmt.getBody().asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
            } else {
                processStatement(foreachStmt.getBody(), method, dataFlowRelations, importMap, variableTypes);
            }
        }
        // P1-7: 补充 switch 语句处理
        else if (stmt.isSwitchStmt()) {
            com.github.javaparser.ast.stmt.SwitchStmt switchStmt = stmt.asSwitchStmt();
            // 处理 switch 选择器表达式
            processExpression(switchStmt.getSelector(), method, dataFlowRelations, stmt, importMap, variableTypes);
            // 处理每个 case 分支中的语句（JavaParser 3.x 使用 SwitchEntry）
            for (com.github.javaparser.ast.stmt.SwitchEntry entry : switchStmt.getEntries()) {
                for (com.github.javaparser.ast.stmt.Statement entryStmt : entry.getStatements()) {
                    processStatement(entryStmt, method, dataFlowRelations, importMap, variableTypes);
                }
            }
        }
        // P1-7: 补充 synchronized 块处理
        else if (stmt instanceof com.github.javaparser.ast.stmt.SynchronizedStmt) {
            com.github.javaparser.ast.stmt.SynchronizedStmt syncStmt = (com.github.javaparser.ast.stmt.SynchronizedStmt) stmt;
            processExpression(syncStmt.getExpression(), method, dataFlowRelations, stmt, importMap, variableTypes);
            processBlockStmt(syncStmt.getBody(), method, dataFlowRelations, importMap, variableTypes);
        }
        // P1-7: 补充 throw 语句处理
        else if (stmt.isThrowStmt()) {
            com.github.javaparser.ast.stmt.ThrowStmt throwStmt = stmt.asThrowStmt();
            processExpression(throwStmt.getExpression(), method, dataFlowRelations, stmt, importMap, variableTypes);
        }
        else if (stmt.isBlockStmt()) {
            processBlockStmt(stmt.asBlockStmt(), method, dataFlowRelations, importMap, variableTypes);
        }
    }
    
    /**
     * 处理代码块
     */
    private void processBlockStmt(com.github.javaparser.ast.stmt.BlockStmt blockStmt, MethodInfo method, List<CodeParser.DataFlowRelation> dataFlowRelations, Map<String, String> importMap, Map<String, String> variableTypes) {
        for (com.github.javaparser.ast.stmt.Statement stmt : blockStmt.getStatements()) {
            processStatement(stmt, method, dataFlowRelations, importMap, variableTypes);
        }
    }
    
    /**
     * 处理表达式，分析其中的数据流
     */
    private void processExpression(com.github.javaparser.ast.expr.Expression expr, MethodInfo method, List<CodeParser.DataFlowRelation> dataFlowRelations, com.github.javaparser.ast.stmt.Statement stmt, Map<String, String> importMap, Map<String, String> variableTypes) {
        // 处理赋值表达式
        if (expr.isAssignExpr()) {
            com.github.javaparser.ast.expr.AssignExpr assignExpr = expr.asAssignExpr();
            com.github.javaparser.ast.expr.Expression targetExpr = assignExpr.getTarget();

            // D-III 修复：提取赋值左侧的目标变量名，扩展支持 FieldAccessExpr / ArrayAccessExpr，
            // 不再只处理 NameExpr，避免 arr[i]=val / obj.field=val 等场景产生"死端"。
            String targetVar = null;
            if (targetExpr.isNameExpr()) {
                targetVar = targetExpr.asNameExpr().getNameAsString();
            } else if (targetExpr.isFieldAccessExpr()) {
                // obj.field = val → 用字段名作为污点目标
                targetVar = targetExpr.asFieldAccessExpr().getNameAsString();
            } else if (targetExpr.isArrayAccessExpr()) {
                // arr[i] = val → 用数组变量名作为污点目标（保守：整个数组视为被污染）
                com.github.javaparser.ast.expr.Expression arrayExpr =
                        targetExpr.asArrayAccessExpr().getName();
                if (arrayExpr.isNameExpr()) {
                    targetVar = arrayExpr.asNameExpr().getNameAsString();
                }
            }

            if (targetVar != null) {
                com.github.javaparser.ast.expr.Expression valueExpr = assignExpr.getValue();

                // 处理方法调用
                if (valueExpr.isMethodCallExpr()) {
                    processMethodCall(valueExpr.asMethodCallExpr(), targetVar, method, dataFlowRelations, stmt, importMap, variableTypes);
                }
                // 处理new表达式（先声明后赋值形态：fis = new FileInputStream(fileName)）
                // 与 VariableDeclarationExpr 形态同构：此前重赋值形态只落 var→var 关系，
                // 「实参 → [method]Type.<init>」缺失导致构造器 Sink 危险槽位判定结构性漏报
                else if (valueExpr.isObjectCreationExpr()) {
                    com.github.javaparser.ast.expr.ObjectCreationExpr objectCreationExpr = valueExpr.asObjectCreationExpr();
                    String constructorType = objectCreationExpr.getType().asString();
                    if (importMap != null) {
                        String typeName = constructorType.split("<")[0].trim();
                        String resolvedTypeName = resolveClassName(typeName, importMap);
                        if (!resolvedTypeName.equals(typeName)) {
                            constructorType = constructorType.replace(typeName, resolvedTypeName);
                        }
                    }
                    int ctorLine = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                    String constructorInitTarget = "[method]" + constructorType.trim() + ".<init>";
                    String ctorTargetDisplay = variableTypes.containsKey(targetVar) ? variableTypes.get(targetVar) + " " + targetVar : targetVar;
                    CodeParser.DataFlowRelation constructorRelation = new CodeParser.DataFlowRelation();
                    constructorRelation.setSourceVariable(constructorInitTarget);
                    constructorRelation.setTargetVariable(ctorTargetDisplay);
                    constructorRelation.setLine(ctorLine);
                    dataFlowRelations.add(constructorRelation);
                    List<com.github.javaparser.ast.expr.Expression> constructorArgs =
                            objectCreationExpr.getArguments();
                    for (int argIdx = 0; argIdx < constructorArgs.size(); argIdx++) {
                        com.github.javaparser.ast.expr.Expression argExpr = constructorArgs.get(argIdx);
                        // 叶子变量闭包（含直接 NameExpr 与嵌套调用/二元表达式内的变量），
                        // 与 D-new4 传递闭包同口径
                        for (String leafVar : extractVariablesFromExpression(argExpr)) {
                            String leafDisplay = variableTypes.containsKey(leafVar) ? variableTypes.get(leafVar) + " " + leafVar : leafVar;
                            CodeParser.DataFlowRelation leafRelation = new CodeParser.DataFlowRelation();
                            leafRelation.setSourceVariable(leafDisplay);
                            leafRelation.setTargetVariable(constructorInitTarget);
                            leafRelation.setLine(ctorLine);
                            leafRelation.setArgIndex(argIdx);
                            dataFlowRelations.add(leafRelation);
                        }
                    }
                }
                // 处理变量引用
                else if (valueExpr.isNameExpr()) {
                    String sourceVar = valueExpr.asNameExpr().getNameAsString();
                    int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                    String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                    String targetDisplay = variableTypes.containsKey(targetVar) ? variableTypes.get(targetVar) + " " + targetVar : targetVar;
                    CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                    relation.setSourceVariable(sourceDisplay);
                    relation.setTargetVariable(targetDisplay);
                    relation.setLine(line);
                    dataFlowRelations.add(relation);
                }
                // 处理其他表达式（含二元表达式、三元等）
                else {
                    List<String> sourceVars = extractVariablesFromExpression(valueExpr);
                    int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
                    for (String sourceVar : sourceVars) {
                        String sourceDisplay = variableTypes.containsKey(sourceVar) ? variableTypes.get(sourceVar) + " " + sourceVar : sourceVar;
                        String targetDisplay = variableTypes.containsKey(targetVar) ? variableTypes.get(targetVar) + " " + targetVar : targetVar;
                        CodeParser.DataFlowRelation relation = new CodeParser.DataFlowRelation();
                        relation.setSourceVariable(sourceDisplay);
                        relation.setTargetVariable(targetDisplay);
                        relation.setLine(line);
                        dataFlowRelations.add(relation);
                    }
                }
            }
        }
        // 处理方法调用表达式
        else if (expr.isMethodCallExpr()) {
            processMethodCall(expr.asMethodCallExpr(), null, method, dataFlowRelations, stmt, importMap, variableTypes);
        }
        // 处理其他类型的表达式
        else {
            // 提取表达式中的所有变量
            List<String> variables = extractVariablesFromExpression(expr);
            // 这里可以添加其他类型表达式的处理逻辑
        }
    }
    
    /**
     * 处理方法调用，分析其中的数据流
     */
    private void processMethodCall(com.github.javaparser.ast.expr.MethodCallExpr methodCall, String targetVar, MethodInfo method, List<CodeParser.DataFlowRelation> dataFlowRelations, com.github.javaparser.ast.stmt.Statement stmt, Map<String, String> importMap, Map<String, String> variableTypes) {
        String methodName = methodCall.getNameAsString();
        int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
        
        // 提取方法所属的类或对象
        String methodWithClass = methodName + "()";
        String scopeString = null;
        
        if (methodCall.getScope().isPresent()) {
            com.github.javaparser.ast.expr.Expression scope = methodCall.getScope().get();
            String fullClassName = null;
            if (scope.isNameExpr()) {
                String scopeName = scope.asNameExpr().getNameAsString();
                // 复用 resolveClassName：importMap → java.lang → java.io → 原样
                String resolved = resolveClassName(scopeName, importMap);
                if (!resolved.equals(scopeName)) {
                    // 已解析为全限定类名（类调用，如 System.xxx / Runtime.xxx）
                    fullClassName = resolved;
                    methodWithClass = resolved + "." + methodName + "()";
                } else if (variableTypes != null && variableTypes.containsKey(scopeName)) {
                    // 实例变量调用：显示"类型 变量名"
                    String varType = variableTypes.get(scopeName);
                    String scopeDisplay = (varType != null ? varType + " " : "") + scopeName;
                    fullClassName = scopeDisplay;
                    methodWithClass = scopeDisplay + "." + methodName + "()";
                } else {
                    fullClassName = scopeName;
                    methodWithClass = scopeName + "." + methodName + "()";
                }
                scopeString = scopeName;
            } else if (scope.isFieldAccessExpr()) {
                com.github.javaparser.ast.expr.FieldAccessExpr fieldAccess = scope.asFieldAccessExpr();
                String fieldName = fieldAccess.getNameAsString();
                // 复用 resolveClassName 解析全限定名，正确区分 java.lang / java.io 包
                String resolved = resolveClassName(fieldName, importMap);
                if (!resolved.equals(fieldName)) {
                    fullClassName = resolved;
                    methodWithClass = resolved + "." + methodName + "()";
                } else {
                    // 检查是否是 this.field 形式
                    com.github.javaparser.ast.expr.Expression scopeExpr = fieldAccess.getScope();
                    if (scopeExpr.isThisExpr() && variableTypes != null && variableTypes.containsKey(fieldName)) {
                        String varType = variableTypes.get(fieldName);
                        fullClassName = (varType != null ? varType + " " : "") + fieldName;
                        methodWithClass = fullClassName + "." + methodName + "()";
                    } else {
                        fullClassName = fieldName;
                        methodWithClass = fieldName + "." + methodName + "()";
                    }
                }
                scopeString = fieldName;
            } else if (scope.isMethodCallExpr()) {
                // 链式方法调用，如 obj.method1().method2()
                com.github.javaparser.ast.expr.MethodCallExpr nestedMethodCall = scope.asMethodCallExpr();
                // 递归处理嵌套方法调用
                processMethodCall(nestedMethodCall, null, method, dataFlowRelations, stmt, importMap, variableTypes);
                String nestedMethodWithClass = getMethodCallString(nestedMethodCall, importMap, variableTypes);
                // 创建嵌套方法调用到当前方法调用的数据流
                CodeParser.DataFlowRelation nestedRelation = new CodeParser.DataFlowRelation();
                nestedRelation.setSourceVariable(nestedMethodWithClass);
                nestedRelation.setTargetVariable(methodWithClass);
                nestedRelation.setLine(line);
                dataFlowRelations.add(nestedRelation);
                methodWithClass = nestedMethodWithClass + "." + methodName + "()";
                fullClassName = nestedMethodWithClass;
                scopeString = nestedMethodWithClass;
            } else if (scope.isThisExpr()) {
                // this.method() — 当前实例方法调用
                fullClassName = "this";
                methodWithClass = "this." + methodName + "()";
                scopeString = "this";
            } else if (scope.isSuperExpr()) {
                // super.method() — 父类方法调用
                fullClassName = "super";
                methodWithClass = "super." + methodName + "()";
                scopeString = "super";
            } else if (scope.isObjectCreationExpr()) {
                // new Foo().method() — 匿名对象调用
                String createdType = scope.asObjectCreationExpr().getType().asString();
                String resolved = resolveClassName(createdType.split("<")[0].trim(), importMap);
                fullClassName = resolved;
                methodWithClass = resolved + "." + methodName + "()";
                scopeString = createdType;
            } else {
                // 其他 scope 类型（数组访问、条件表达式、类型转换等），使用源码字面量作为 fallback
                String scopeText = scope.toString();
                fullClassName = scopeText;
                methodWithClass = scopeText + "." + methodName + "()";
                scopeString = scopeText;
            }

            // 构建 scope → method 数据流关系（fullClassName 此时保证非 null）
            CodeParser.DataFlowRelation callRelation = new CodeParser.DataFlowRelation();
            String effectiveSource = (fullClassName != null && fullClassName.endsWith("()"))
                    ? "[method]" + fullClassName
                    : fullClassName;
            callRelation.setSourceVariable(effectiveSource);
            callRelation.setTargetVariable("[method]" + methodCall.toString());
            callRelation.setLine(line);
            dataFlowRelations.add(callRelation);
        }


        // D-I 修复：无论是否有赋值目标（targetVar），都统一剥去 methodWithClass 的类型前缀，
        // 确保 arg→method 关系的 target 格式为 [method]varName.method()，而非
        // [method]TypeName varName.method()（void sink 漏报的根因）。
        // TT-06 加固：用 lastIndexOf 而非 split(" ",2) —— 泛型类型本身含空格
        // （如 "Map<String, String> m"）时 split 会剥错段；变量名/方法名不含空格，
        // 取最后一个空格之后的内容恒为 "varName.method()"。
        if (methodWithClass.endsWith("()") && !methodWithClass.startsWith("[method]")) {
            int lastSpace = methodWithClass.lastIndexOf(' ');
            String stripped = lastSpace >= 0
                    ? methodWithClass.substring(lastSpace + 1)
                    : methodWithClass;
            methodWithClass = "[method]" + stripped;
        }

        // 如果有目标变量，创建方法调用到变量的数据流
        if (targetVar != null) {
            CodeParser.DataFlowRelation callRelation = new CodeParser.DataFlowRelation();
            callRelation.setSourceVariable(methodWithClass);
            callRelation.setTargetVariable(targetVar);
            callRelation.setLine(line);
            dataFlowRelations.add(callRelation);
        }

        // D-IV 修复：按参数索引遍历，将 argIndex 写入 arg→method 关系，
        // 供 collectTaintedArgIndices 精确确定哪个参数被污染（代替硬编码 0）。
        List<com.github.javaparser.ast.expr.Expression> args = methodCall.getArguments();
        for (int argIdx = 0; argIdx < args.size(); argIdx++) {
            com.github.javaparser.ast.expr.Expression argExpr = args.get(argIdx);
            if (argExpr.isNameExpr()) {
                String paramVar = argExpr.asNameExpr().getNameAsString();
                String paramDisplay = (variableTypes != null && variableTypes.containsKey(paramVar))
                        ? variableTypes.get(paramVar) + " " + paramVar : paramVar;
                CodeParser.DataFlowRelation intoMethodRelation = new CodeParser.DataFlowRelation();
                intoMethodRelation.setSourceVariable(paramDisplay);
                intoMethodRelation.setTargetVariable(methodWithClass);
                intoMethodRelation.setLine(line);
                intoMethodRelation.setArgIndex(argIdx);  // D-IV
                dataFlowRelations.add(intoMethodRelation);

                if (targetVar != null && !isCarrierObjectDisplay(paramDisplay)) {
                    // 类型导向 arg→result（第三轮②）：载体对象（request/response/session 等）
                    // 不整体参与实参→返回值传播——其污点应经读取方法（getParameter 等）进入，
                    // 而非「request 作实参 ⇒ 方法返回值污点」的整对象过近似
                    CodeParser.DataFlowRelation paramRelation = new CodeParser.DataFlowRelation();
                    paramRelation.setSourceVariable(paramDisplay);
                    paramRelation.setTargetVariable(targetVar);
                    paramRelation.setLine(line);
                    paramRelation.setArgIndex(argIdx);  // D-IV
                    dataFlowRelations.add(paramRelation);
                }
            } else if (argExpr.isLambdaExpr()) {
                processLambdaExpression(argExpr.asLambdaExpr(), method, dataFlowRelations, stmt, importMap, variableTypes);
                for (String capturedVar : extractVariablesFromExpression(argExpr)) {
                    String capturedDisplay = (variableTypes != null && variableTypes.containsKey(capturedVar))
                            ? variableTypes.get(capturedVar) + " " + capturedVar : capturedVar;
                    CodeParser.DataFlowRelation capturedRelation = new CodeParser.DataFlowRelation();
                    capturedRelation.setSourceVariable(capturedDisplay);
                    capturedRelation.setTargetVariable(methodWithClass);
                    capturedRelation.setLine(line);
                    capturedRelation.setArgIndex(argIdx);
                    dataFlowRelations.add(capturedRelation);
                }
            } else if (argExpr.isMethodCallExpr()) {
                com.github.javaparser.ast.expr.MethodCallExpr nestedMethodCall = argExpr.asMethodCallExpr();
                processMethodCall(nestedMethodCall, null, method, dataFlowRelations, stmt, importMap, variableTypes);
                String nestedMethodWithClass = getMethodCallString(nestedMethodCall, importMap, variableTypes);
                CodeParser.DataFlowRelation nestedRelation = new CodeParser.DataFlowRelation();
                nestedRelation.setSourceVariable(nestedMethodWithClass);
                nestedRelation.setTargetVariable(methodWithClass);
                nestedRelation.setLine(line);
                nestedRelation.setArgIndex(argIdx);  // D-IV
                dataFlowRelations.add(nestedRelation);

                // D-new4: 传递闭包修复 — 提取嵌套表达式中所有叶子变量，直接连接到当前外层方法。
                // 解决链式调用（如 Arrays.asList(command.split(" "))）中污点仅能逐跳传播导致断裂的问题。
                // 例：command → command.split() → Arrays.asList()，同时补充生成 command → Arrays.asList()
                for (String leafVar : extractVariablesFromExpression(argExpr)) {
                    String leafDisplay = (variableTypes != null && variableTypes.containsKey(leafVar))
                            ? variableTypes.get(leafVar) + " " + leafVar : leafVar;
                    CodeParser.DataFlowRelation leafRelation = new CodeParser.DataFlowRelation();
                    leafRelation.setSourceVariable(leafDisplay);
                    leafRelation.setTargetVariable(methodWithClass);
                    leafRelation.setLine(line);
                    leafRelation.setArgIndex(argIdx);
                    dataFlowRelations.add(leafRelation);
                }

                if (targetVar != null) {
                    CodeParser.DataFlowRelation nestedToTargetRelation = new CodeParser.DataFlowRelation();
                    nestedToTargetRelation.setSourceVariable(nestedMethodWithClass);
                    nestedToTargetRelation.setTargetVariable(targetVar);
                    nestedToTargetRelation.setLine(line);
                    nestedToTargetRelation.setArgIndex(argIdx);  // D-IV
                    dataFlowRelations.add(nestedToTargetRelation);
                }
            } else {
                // D-V 修复：使用 AST Expression 版 extractVariablesFromExpression，
                // 避免 String 版本重复触发 JavaParser 全量解析。
                List<String> paramVars = extractVariablesFromExpression(argExpr);
                for (String paramVar : paramVars) {
                    String paramDisplay = (variableTypes != null && variableTypes.containsKey(paramVar))
                            ? variableTypes.get(paramVar) + " " + paramVar : paramVar;
                    CodeParser.DataFlowRelation intoMethodRelation = new CodeParser.DataFlowRelation();
                    intoMethodRelation.setSourceVariable(paramDisplay);
                    intoMethodRelation.setTargetVariable(methodWithClass);
                    intoMethodRelation.setLine(line);
                    intoMethodRelation.setArgIndex(argIdx);  // D-IV
                    dataFlowRelations.add(intoMethodRelation);

                    if (targetVar != null && !isCarrierObjectDisplay(paramDisplay)) {
                        CodeParser.DataFlowRelation paramRelation = new CodeParser.DataFlowRelation();
                        paramRelation.setSourceVariable(paramDisplay);
                        paramRelation.setTargetVariable(targetVar);
                        paramRelation.setLine(line);
                        paramRelation.setArgIndex(argIdx);  // D-IV
                        dataFlowRelations.add(paramRelation);
                    }
                }
            }
        }
    }

    private void processLambdaExpression(LambdaExpr lambdaExpr,
                                         MethodInfo method,
                                         List<CodeParser.DataFlowRelation> dataFlowRelations,
                                         Statement parentStmt,
                                         Map<String, String> importMap,
                                         Map<String, String> variableTypes) {
        Map<String, String> lambdaVariableTypes = new HashMap<>();
        if (variableTypes != null) {
            lambdaVariableTypes.putAll(variableTypes);
        }
        for (Parameter parameter : lambdaExpr.getParameters()) {
            String type = parameter.getType().asString();
            if (type != null && !type.trim().isEmpty() && !"var".equals(type)) {
                lambdaVariableTypes.put(parameter.getNameAsString(), type);
            }
        }
        Statement body = lambdaExpr.getBody();
        if (body.isBlockStmt()) {
            processBlockStmt(body.asBlockStmt(), method, dataFlowRelations, importMap, lambdaVariableTypes);
        } else {
            processStatement(body, method, dataFlowRelations, importMap, lambdaVariableTypes);
        }
    }
    
    /**
     * 获取方法调用的字符串表示（含全限定类名解析）。
     * <p>修复：原实现缺少 java.lang 类解析、variableTypes 查找和链式调用递归，
     * 导致 Runtime.getRuntime().exec() 被解析为 "Runtime.getRuntime().exec()"
     * 而非 "java.lang.Runtime.getRuntime().exec()"。</p>
     */
    private String getMethodCallString(com.github.javaparser.ast.expr.MethodCallExpr methodCall, Map<String, String> importMap) {
        return getMethodCallString(methodCall, importMap, null);
    }

    private String getMethodCallString(com.github.javaparser.ast.expr.MethodCallExpr methodCall, Map<String, String> importMap, Map<String, String> variableTypes) {
        String methodName = methodCall.getNameAsString();
        String methodWithClass = methodName + "()";
        if (methodCall.getScope().isPresent()) {
            com.github.javaparser.ast.expr.Expression scope = methodCall.getScope().get();
            if (scope.isNameExpr()) {
                String scopeName = scope.asNameExpr().getNameAsString();
                // 1. importMap → java.lang → java.io
                String resolved = resolveClassName(scopeName, importMap);
                if (!resolved.equals(scopeName)) {
                    // 已解析为全限定名（类名）
                    methodWithClass = resolved + "." + methodName + "()";
                } else {
                    // 2. variableTypes 查找（实例变量）
                    if (variableTypes != null && variableTypes.containsKey(scopeName)) {
                        String varType = variableTypes.get(scopeName);
                        methodWithClass = varType + " " + scopeName + "." + methodName + "()";
                    } else {
                        methodWithClass = scopeName + "." + methodName + "()";
                    }
                }
            } else if (scope.isFieldAccessExpr()) {
                com.github.javaparser.ast.expr.FieldAccessExpr fieldAccess = scope.asFieldAccessExpr();
                String fieldName = fieldAccess.getNameAsString();
                String resolved = resolveClassName(fieldName, importMap);
                if (!resolved.equals(fieldName)) {
                    methodWithClass = resolved + "." + methodName + "()";
                } else if (variableTypes != null && variableTypes.containsKey(fieldName)) {
                    methodWithClass = variableTypes.get(fieldName) + " " + fieldName + "." + methodName + "()";
                } else {
                    methodWithClass = fieldName + "." + methodName + "()";
                }
            } else if (scope.isMethodCallExpr()) {
                // 3. 链式调用递归
                String nestedStr = getMethodCallString(scope.asMethodCallExpr(), importMap, variableTypes);
                methodWithClass = nestedStr + "." + methodName + "()";
            }
        }
        return methodWithClass;
    }
    
    /**
     * 从表达式中提取变量
     */
    /**
     * 载体对象类型（第三轮②类型导向传播）：请求/响应/会话/上下文/用户主体——
     * 这类对象本身不是污点值，污点经其读取方法进入；作实参传递时不应把返回值整体标污。
     * 判定基于 paramDisplay 的类型段（"javax.servlet.http.HttpServletRequest request" → 类型段
     * 以这些后缀结尾）；无类型信息（裸变量名）时返回 false（保守保持旧传播行为）。
     */
    private static boolean isCarrierObjectDisplay(String display) {
        if (display == null) {
            return false;
        }
        int lastSpace = display.lastIndexOf(' ');
        if (lastSpace <= 0) {
            return false; // 裸变量名，无类型信息
        }
        String type = display.substring(0, lastSpace);
        return type.endsWith("HttpServletRequest") || type.endsWith("ServletRequest")
                || type.endsWith("HttpServletResponse") || type.endsWith("ServletResponse")
                || type.endsWith("ServletContext") || type.endsWith("HttpSession")
                || type.endsWith("Principal");
    }

    private List<String> extractVariablesFromExpression(com.github.javaparser.ast.expr.Expression expr) {
        List<String> variables = new ArrayList<>();
        
        // 处理不同类型的表达式
        if (expr == null) {
            return variables;
        }
        
        // 处理变量引用
        if (expr.isNameExpr()) {
            variables.add(expr.asNameExpr().getNameAsString());
        }
        // 处理二元表达式（如UPLOAD_DIR + fileName）
        else if (expr.isBinaryExpr()) {
            com.github.javaparser.ast.expr.BinaryExpr binaryExpr = expr.asBinaryExpr();
            // 递归处理左右操作数
            variables.addAll(extractVariablesFromExpression(binaryExpr.getLeft()));
            variables.addAll(extractVariablesFromExpression(binaryExpr.getRight()));
        }
        // 处理字段访问表达式
        else if (expr.isFieldAccessExpr()) {
            variables.add(expr.asFieldAccessExpr().toString());
        }
        // 处理方法调用表达式
        else if (expr.isMethodCallExpr()) {
            com.github.javaparser.ast.expr.MethodCallExpr methodCall = expr.asMethodCallExpr();
            // 处理方法调用的作用域
            if (methodCall.getScope().isPresent()) {
                variables.addAll(extractVariablesFromExpression(methodCall.getScope().get()));
            }
            // 处理方法参数
            for (com.github.javaparser.ast.expr.Expression arg : methodCall.getArguments()) {
                variables.addAll(extractVariablesFromExpression(arg));
            }
            // TODO-186 字段流：无作用域、无实参的调用是同类内访问器形态（getter），
            // 返回值可能承载外部输入（Struts params 拦截器 setter→字段→getter→sink、
            // ActionContext 封装等）——方法名作为伪叶子参与关系闭包（与 D-new4 同口径）。
            // 名碰撞由污点核的 \b 边界正则键匹配防（getIp 不匹配 getIpAddress/description），
            // 非污点访问器产生的关系源不命中任何污点键、天然惰性。
            if (!methodCall.getScope().isPresent() && methodCall.getArguments().isEmpty()) {
                variables.add(methodCall.getNameAsString());
            }
        }
        // 处理 lambda：提取 body 中捕获的外层变量，排除 lambda 自己的形参
        else if (expr.isLambdaExpr()) {
            LambdaExpr lambdaExpr = expr.asLambdaExpr();
            Set<String> lambdaParams = new HashSet<>();
            lambdaExpr.getParameters().forEach(parameter -> lambdaParams.add(parameter.getNameAsString()));
            for (NameExpr nameExpr : lambdaExpr.getBody().findAll(NameExpr.class)) {
                String name = nameExpr.getNameAsString();
                if (!lambdaParams.contains(name)) {
                    variables.add(name);
                }
            }
        }
        // 处理对象创建表达式
        else if (expr.isObjectCreationExpr()) {
            com.github.javaparser.ast.expr.ObjectCreationExpr objectCreation = expr.asObjectCreationExpr();
            // 处理构造函数参数
            for (com.github.javaparser.ast.expr.Expression arg : objectCreation.getArguments()) {
                variables.addAll(extractVariablesFromExpression(arg));
            }
        }
        // 处理数组创建/初始化器（能力提升：Object[] obj = {"a", bar} / new String[]{bar}）
        else if (expr.isArrayCreationExpr()) {
            com.github.javaparser.ast.expr.ArrayCreationExpr arrayCreation = expr.asArrayCreationExpr();
            if (arrayCreation.getInitializer().isPresent()) {
                for (com.github.javaparser.ast.expr.Expression value : arrayCreation.getInitializer().get().getValues()) {
                    variables.addAll(extractVariablesFromExpression(value));
                }
            }
        }
        // 裸数组初始化器形态
        else if (expr.isArrayInitializerExpr()) {
            for (com.github.javaparser.ast.expr.Expression value : expr.asArrayInitializerExpr().getValues()) {
                variables.addAll(extractVariablesFromExpression(value));
            }
        }
        // 处理强制转换表达式（能力提升：(String) map.get(k) 此前整表达式被丢弃）
        else if (expr.isCastExpr()) {
            variables.addAll(extractVariablesFromExpression(expr.asCastExpr().getExpression()));
        }
        // 处理三元条件表达式（第四轮能力提升）：cond ? a : b 两支叶子都参与关系闭包。
        // 此前整表达式被丢弃——bar = cond ? "const" : param 的 param 支结构性丢失（FN）；
        // 常量条件可折叠时由方法体剪枝（pruneConstantConditions）先收敛为单支，
        // 不可折叠的动态条件保持双支 may 语义（D3 路径敏感的保守近似）。
        else if (expr.isConditionalExpr()) {
            com.github.javaparser.ast.expr.ConditionalExpr conditionalExpr = expr.asConditionalExpr();
            variables.addAll(extractVariablesFromExpression(conditionalExpr.getThenExpr()));
            variables.addAll(extractVariablesFromExpression(conditionalExpr.getElseExpr()));
            // 条件中的变量不算数据流源（条件读取≠赋值传播）
        }
        // 处理数组读取表达式（第四轮能力提升）：param = values[0] 此前整表达式被丢弃，
        // 以数组变量为源（保守：任一元素污点即整组可能污点，与 D-III 写侧口径一致）
        else if (expr.isArrayAccessExpr()) {
            variables.addAll(extractVariablesFromExpression(expr.asArrayAccessExpr().getName()));
        }
        // 处理括号表达式（第四轮能力提升）：((7 * 42) - num) 形态此前被丢弃
        else if (expr.isEnclosedExpr()) {
            variables.addAll(extractVariablesFromExpression(expr.asEnclosedExpr().getInner()));
        }

        return variables;
    }

    // ------------------------------------------------------------------
    // 常量条件折叠（第四轮能力提升）
    // ------------------------------------------------------------------

    /**
     * 方法体常量条件剪枝（第四轮能力提升）：在<b>克隆</b>的方法体上做两件事——
     * <ol>
     *   <li>三元常量折叠：{@code cond ? a : b} 条件可求值 → 收敛为命中支；</li>
     *   <li>if 常量剪枝：{@code if (常量条件)} 只保留命中分支（含 else-if 链与嵌套块）。</li>
     * </ol>
     * 背景：OWASP 语料大量 {@code (7*42)-num > 200 ? "const" : param} 形态的定分支
     * 赋值——双支 may 合并是结构性误报源（常量支命中时污点支仍参与传播），不提取则
     * 是结构性漏报源（param 支丢失）。本方法实现 D3（路径敏感）的窄近似：
     * <b>仅折叠编译期可求值的条件</b>（字面量算术 + 方法内 int/long 常量表），
     * 动态条件保持既有双支 may 语义不变。线程安全：全部状态为方法内局部量，
     * 不触碰实例字段（本类存在长生命周期实例，见 CPGParserEngine）。
     */
    private void pruneConstantConditions(com.github.javaparser.ast.stmt.BlockStmt body) {
        ConstEnv env = collectConstants(body);
        foldConstantTernaries(body, env);
        pruneStatementList(body.getStatements(), env);
    }

    /**
     * 方法体编译期常量环境（第五轮扩展）：int/long、String、char 三类字面量常量表。
     * 整方法体一趟收集（声明顺序无关近似——晚于使用点声明的常量也可见，罕见且无害），
     * 供常量条件折叠（if/三元）与常量 switch 选择器折叠（{@code char c = "ABC".charAt(1);
     * switch (c)}）求值。
     */
    private static final class ConstEnv {
        final Map<String, Long> ints = new HashMap<>();
        final Map<String, String> strings = new HashMap<>();
        final Map<String, Character> chars = new HashMap<>();
    }

    /** 收集方法体内三类字面量常量声明（{@code int num = 86; String s = "x"; char c = s.charAt(0);}）。 */
    private ConstEnv collectConstants(com.github.javaparser.ast.stmt.BlockStmt body) {
        ConstEnv env = new ConstEnv();
        for (com.github.javaparser.ast.expr.VariableDeclarationExpr decl
                : body.findAll(com.github.javaparser.ast.expr.VariableDeclarationExpr.class)) {
            String type = decl.getElementType().asString().split("<")[0].trim();
            String normalized = type.contains(".")
                    ? type.substring(type.lastIndexOf('.') + 1) : type;
            for (com.github.javaparser.ast.body.VariableDeclarator declarator : decl.getVariables()) {
                if (!declarator.getInitializer().isPresent()) {
                    continue;
                }
                com.github.javaparser.ast.expr.Expression init = declarator.getInitializer().get();
                String name = declarator.getNameAsString();
                if ("int".equals(normalized) || "long".equals(normalized)
                        || "Integer".equals(normalized) || "Long".equals(normalized)) {
                    Long value = evalConstLong(init, env.ints);
                    if (value != null) {
                        env.ints.put(name, value);
                    }
                } else if ("String".equals(normalized)) {
                    String value = evalConstString(init, env);
                    if (value != null) {
                        env.strings.put(name, value);
                    }
                } else if ("char".equals(normalized) || "Character".equals(normalized)) {
                    Character value = evalConstChar(init, env);
                    if (value != null) {
                        env.chars.put(name, value);
                    }
                }
            }
        }
        // 2026-11-05 修复：被重新赋值的变量不是编译期常量——初始化字面量在赋值后失效
        // （num = Integer.parseInt(...) / num++ 均为 AssignExpr/UnaryExpr 写入，不经声明路径）。
        // 带旧值折叠 if/三元会剪掉运行时真实执行的分支（安全审计漏报方向），写入过的名字一律出表
        //（宁少折叠不误剪；声明顺序无关近似维持不变，见类注释）。
        java.util.Set<String> reassigned = new java.util.HashSet<>();
        for (com.github.javaparser.ast.expr.AssignExpr assign
                : body.findAll(com.github.javaparser.ast.expr.AssignExpr.class)) {
            if (assign.getTarget().isNameExpr()) {
                reassigned.add(assign.getTarget().asNameExpr().getNameAsString());
            }
        }
        for (com.github.javaparser.ast.expr.UnaryExpr unary
                : body.findAll(com.github.javaparser.ast.expr.UnaryExpr.class)) {
            com.github.javaparser.ast.expr.UnaryExpr.Operator op = unary.getOperator();
            if ((op == com.github.javaparser.ast.expr.UnaryExpr.Operator.POSTFIX_INCREMENT
                    || op == com.github.javaparser.ast.expr.UnaryExpr.Operator.PREFIX_INCREMENT
                    || op == com.github.javaparser.ast.expr.UnaryExpr.Operator.POSTFIX_DECREMENT
                    || op == com.github.javaparser.ast.expr.UnaryExpr.Operator.PREFIX_DECREMENT)
                    && unary.getExpression().isNameExpr()) {
                reassigned.add(unary.getExpression().asNameExpr().getNameAsString());
            }
        }
        if (!reassigned.isEmpty()) {
            env.ints.keySet().removeAll(reassigned);
            env.strings.keySet().removeAll(reassigned);
            env.chars.keySet().removeAll(reassigned);
        }
        return env;
    }

    /** 三元常量折叠：循环替换可求值条件的三元为命中支（至多 5 轮，覆盖嵌套三元）。 */
    private void foldConstantTernaries(com.github.javaparser.ast.stmt.BlockStmt body,
                                       ConstEnv env) {
        for (int round = 0; round < 5; round++) {
            boolean replaced = false;
            for (com.github.javaparser.ast.expr.ConditionalExpr ternary
                    : new ArrayList<>(body.findAll(com.github.javaparser.ast.expr.ConditionalExpr.class))) {
                Boolean folded = evalConstBool(ternary.getCondition(), env.ints);
                if (folded != null) {
                    com.github.javaparser.ast.expr.Expression taken = folded.booleanValue()
                            ? ternary.getThenExpr()
                            : ternary.getElseExpr();
                    // taken 已是三元子节点，replace 需无父节点的克隆
                    replaced |= ternary.replace(taken.clone());
                }
            }
            if (!replaced) {
                break;
            }
        }
    }

    /** 语句列表级剪枝：折叠结果为 null（假条件无 else）时移除该语句。 */
    private void pruneStatementList(List<com.github.javaparser.ast.stmt.Statement> statements,
                                    ConstEnv env) {
        for (int i = 0; i < statements.size(); i++) {
            com.github.javaparser.ast.stmt.Statement pruned =
                    pruneStatement(statements.get(i), env);
            if (pruned != null) {
                statements.set(i, pruned);
            } else {
                statements.remove(i);
                i--;
            }
        }
    }

    /**
     * 单语句剪枝：常量 if 折叠为命中分支（递归处理嵌套）；不可折叠的 if 递归其分支
     * （含 else-if 链）；其余复合语句（for/while/try/foreach 的块体）经 findAll 递归。
     * 已知边界：循环/try 的<b>非块单语句体</b>内嵌常量 if 不剪枝（保持 may 语义，语料罕见）。
     */
    private com.github.javaparser.ast.stmt.Statement pruneStatement(
            com.github.javaparser.ast.stmt.Statement stmt, ConstEnv env) {
        if (stmt.isIfStmt()) {
            com.github.javaparser.ast.stmt.IfStmt ifStmt = stmt.asIfStmt();
            Boolean folded = evalConstBool(ifStmt.getCondition(), env.ints);
            if (folded != null) {
                com.github.javaparser.ast.stmt.Statement taken = folded.booleanValue()
                        ? ifStmt.getThenStmt()
                        : (ifStmt.getElseStmt().isPresent() ? ifStmt.getElseStmt().get() : null);
                return taken != null ? pruneStatement(taken, env) : null;
            }
            // 不可折叠：递归两个分支（else-if 链由 pruneStatement(IfStmt) 自然展开）
            ifStmt.setThenStmt(nullSafeBlock(pruneStatement(ifStmt.getThenStmt(), env)));
            if (ifStmt.getElseStmt().isPresent()) {
                ifStmt.setElseStmt(nullSafeBlock(pruneStatement(ifStmt.getElseStmt().get(), env)));
            }
            return stmt;
        }
        if (stmt.isSwitchStmt()) {
            // 第五轮：常量 switch 折叠——选择器为编译期可求值常量（char/int/String）时
            // 只保留命中 case 的语句序列（含 fall-through 穿透与 break 终止、default 兜底）。
            // OWASP 语料 guess.charAt(1)→'B' 选安全分支形态的 may 全分支合并是
            // BenchmarkTest00934/01967/02495 三例误报的共因。
            com.github.javaparser.ast.stmt.Statement folded =
                    foldConstantSwitch(stmt.asSwitchStmt(), env);
            if (folded != null) {
                return pruneStatement(folded, env);
            }
            // 不可折叠：递归各 case 体（case 体非 BlockStmt，findAll(BlockStmt) 覆盖不到）
            for (com.github.javaparser.ast.stmt.SwitchEntry entry : stmt.asSwitchStmt().getEntries()) {
                com.github.javaparser.ast.NodeList<com.github.javaparser.ast.stmt.Statement> entryStmts =
                        entry.getStatements();
                for (int i = 0; i < entryStmts.size(); i++) {
                    com.github.javaparser.ast.stmt.Statement pruned = pruneStatement(entryStmts.get(i), env);
                    if (pruned != null) {
                        entryStmts.set(i, pruned);
                    } else {
                        entryStmts.remove(i);
                        i--;
                    }
                }
            }
            return stmt;
        }
        if (stmt.isBlockStmt()) {
            pruneStatementList(stmt.asBlockStmt().getStatements(), env);
            return stmt;
        }
        // 其余复合语句：递归所有嵌套块体（for/while/do/foreach/try 的 {} 体）
        for (com.github.javaparser.ast.stmt.BlockStmt block : stmt.findAll(com.github.javaparser.ast.stmt.BlockStmt.class)) {
            pruneStatementList(block.getStatements(), env);
        }
        return stmt;
    }

    /**
     * 常量 switch 折叠（第五轮）：选择器编译期可求值 → 返回只含命中路径语句的块
     * （语句内部递归剪枝）；选择器非常量返回 null（调用方保持原 switch 的 may 语义）。
     * fall-through 语义：命中 case 起逐语句收集，遇无标签 break 终止（丢弃 break 本身）；
     * 无命中走 default；均无则空块。
     */
    private com.github.javaparser.ast.stmt.Statement foldConstantSwitch(
            com.github.javaparser.ast.stmt.SwitchStmt switchStmt, ConstEnv env) {
        com.github.javaparser.ast.expr.Expression selector = switchStmt.getSelector();
        Character selChar = evalConstChar(selector, env);
        Long selInt = selChar == null ? evalConstLong(selector, env.ints) : null;
        String selString = (selChar == null && selInt == null) ? evalConstString(selector, env) : null;
        if (selChar == null && selInt == null && selString == null) {
            return null;
        }
        java.util.List<com.github.javaparser.ast.stmt.Statement> taken =
                new ArrayList<com.github.javaparser.ast.stmt.Statement>();
        boolean entered = false;
        com.github.javaparser.ast.stmt.SwitchEntry defaultEntry = null;
        for (com.github.javaparser.ast.stmt.SwitchEntry entry : switchStmt.getEntries()) {
            if (entry.getLabels().isEmpty()) {
                if (entered) {
                    // 2026-11-05 修复：default 位于命中 case 之后（中置/后置）且前者无 break 时，
                    // Java fall-through 会继续执行 default 体——此前无条件 continue 把这些语句
                    // 丢了（欠近似漏报方向）；已进入收集阶段后 default 与普通 case 同收集。
                    for (com.github.javaparser.ast.stmt.Statement entryStmt : entry.getStatements()) {
                        if (isPlainBreak(entryStmt)) {
                            return blockOfPruned(taken, env);
                        }
                        taken.add(entryStmt);
                    }
                    continue;
                }
                defaultEntry = entry;
                continue;
            }
            if (!entered && entryMatches(entry, selChar, selInt, selString, env)) {
                entered = true;
            }
            if (entered) {
                for (com.github.javaparser.ast.stmt.Statement entryStmt : entry.getStatements()) {
                    if (isPlainBreak(entryStmt)) {
                        return blockOfPruned(taken, env); // break：终止 fall-through 收集
                    }
                    taken.add(entryStmt);
                }
            }
        }
        if (!entered) {
            if (defaultEntry == null) {
                return new com.github.javaparser.ast.stmt.BlockStmt(); // 无命中无 default：switch 无效果
            }
            for (com.github.javaparser.ast.stmt.Statement entryStmt : defaultEntry.getStatements()) {
                if (isPlainBreak(entryStmt)) {
                    break;
                }
                taken.add(entryStmt);
            }
        }
        return blockOfPruned(taken, env);
    }

    private boolean entryMatches(com.github.javaparser.ast.stmt.SwitchEntry entry,
                                 Character selChar, Long selInt, String selString, ConstEnv env) {
        for (com.github.javaparser.ast.expr.Expression label : entry.getLabels()) {
            if (selChar != null) {
                Character labelChar = evalConstChar(label, env);
                if (labelChar != null && labelChar.equals(selChar)) {
                    return true;
                }
            } else if (selInt != null) {
                Long labelInt = evalConstLong(label, env.ints);
                if (labelInt != null && labelInt.equals(selInt)) {
                    return true;
                }
            } else {
                String labelString = evalConstString(label, env);
                if (labelString != null && labelString.equals(selString)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isPlainBreak(com.github.javaparser.ast.stmt.Statement stmt) {
        return stmt.isBreakStmt() && !stmt.asBreakStmt().getLabel().isPresent();
    }

    /** 收集语句装配为已剪枝块（空 case 命中 → 空块）。 */
    private com.github.javaparser.ast.stmt.BlockStmt blockOfPruned(
            java.util.List<com.github.javaparser.ast.stmt.Statement> taken, ConstEnv env) {
        com.github.javaparser.ast.stmt.BlockStmt block = new com.github.javaparser.ast.stmt.BlockStmt();
        for (com.github.javaparser.ast.stmt.Statement stmt : taken) {
            com.github.javaparser.ast.stmt.Statement pruned = pruneStatement(stmt, env);
            if (pruned != null) {
                block.addStatement(pruned);
            }
        }
        return block;
    }

    /** 分支剪枝结果为 null（假条件无 else）时以空块占位（IfStmt 分支不可为 null）。 */
    private com.github.javaparser.ast.stmt.Statement nullSafeBlock(
            com.github.javaparser.ast.stmt.Statement stmt) {
        return stmt != null ? stmt : new com.github.javaparser.ast.stmt.BlockStmt();
    }

    /**
     * 整型常量求值：字面量 / 常量表变量 / 一元正负 / 四则与移位、位运算 / 括号。
     * 任何不可求值节点返回 null（调用方按未知处理）。
     */
    private Long evalConstLong(com.github.javaparser.ast.expr.Expression expr,
                               Map<String, Long> intConstants) {
        if (expr == null) {
            return null;
        }
        if (expr.isIntegerLiteralExpr()) {
            try {
                return Long.parseLong(expr.asIntegerLiteralExpr().getValue());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        if (expr.isLongLiteralExpr()) {
            String value = expr.asLongLiteralExpr().getValue();
            if (value.endsWith("L") || value.endsWith("l")) {
                value = value.substring(0, value.length() - 1);
            }
            try {
                return Long.parseLong(value);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        if (expr.isEnclosedExpr()) {
            return evalConstLong(expr.asEnclosedExpr().getInner(), intConstants);
        }
        if (expr.isUnaryExpr()) {
            com.github.javaparser.ast.expr.UnaryExpr unary = expr.asUnaryExpr();
            Long value = evalConstLong(unary.getExpression(), intConstants);
            if (value == null) {
                return null;
            }
            if (unary.getOperator() == com.github.javaparser.ast.expr.UnaryExpr.Operator.PLUS) {
                return value;
            }
            if (unary.getOperator() == com.github.javaparser.ast.expr.UnaryExpr.Operator.MINUS) {
                return -value.longValue();
            }
            return null;
        }
        if (expr.isBinaryExpr()) {
            com.github.javaparser.ast.expr.BinaryExpr binary = expr.asBinaryExpr();
            Long left = evalConstLong(binary.getLeft(), intConstants);
            Long right = evalConstLong(binary.getRight(), intConstants);
            if (left == null || right == null) {
                return null;
            }
            switch (binary.getOperator()) {
                case PLUS: return left.longValue() + right.longValue();
                case MINUS: return left.longValue() - right.longValue();
                case MULTIPLY: return left.longValue() * right.longValue();
                case DIVIDE: return right.longValue() == 0 ? null : left.longValue() / right.longValue();
                case REMAINDER: return right.longValue() == 0 ? null : left.longValue() % right.longValue();
                case LEFT_SHIFT: return left.longValue() << right.longValue();
                case SIGNED_RIGHT_SHIFT: return left.longValue() >> right.longValue();
                case UNSIGNED_RIGHT_SHIFT: return left.longValue() >>> right.longValue();
                case BINARY_AND: return left.longValue() & right.longValue();
                case BINARY_OR: return left.longValue() | right.longValue();
                case XOR: return left.longValue() ^ right.longValue();
                default: return null;
            }
        }
        if (expr.isNameExpr()) {
            return intConstants.get(expr.asNameExpr().getNameAsString());
        }
        return null;
    }

    /**
     * 字符串常量求值（第五轮）：字符串字面量 / 常量表变量。拼接表达式不求值（返回 null）。
     */
    private String evalConstString(com.github.javaparser.ast.expr.Expression expr, ConstEnv env) {
        if (expr == null) {
            return null;
        }
        if (expr.isStringLiteralExpr()) {
            return expr.asStringLiteralExpr().getValue();
        }
        if (expr.isNameExpr()) {
            return env.strings.get(expr.asNameExpr().getNameAsString());
        }
        return null;
    }

    /**
     * 字符常量求值（第五轮）：字符字面量（含常见转义）/ 常量表变量 /
     * {@code strConst.charAt(intConst)}（字符串常量按位取字符）。供常量 switch 折叠。
     */
    private Character evalConstChar(com.github.javaparser.ast.expr.Expression expr, ConstEnv env) {
        if (expr == null) {
            return null;
        }
        if (expr.isCharLiteralExpr()) {
            return unescapeCharLiteral(expr.asCharLiteralExpr().getValue());
        }
        if (expr.isNameExpr()) {
            return env.chars.get(expr.asNameExpr().getNameAsString());
        }
        if (expr.isEnclosedExpr()) {
            return evalConstChar(expr.asEnclosedExpr().getInner(), env);
        }
        if (expr.isMethodCallExpr()) {
            com.github.javaparser.ast.expr.MethodCallExpr call = expr.asMethodCallExpr();
            if ("charAt".equals(call.getNameAsString()) && call.getArguments().size() == 1
                    && call.getScope().isPresent() && call.getScope().get().isNameExpr()) {
                String receiver = env.strings.get(call.getScope().get().asNameExpr().getNameAsString());
                Long index = evalConstLong(call.getArguments().get(0), env.ints);
                if (receiver != null && index != null
                        && index.longValue() >= 0 && index.longValue() < receiver.length()) {
                    return Character.valueOf(receiver.charAt(index.intValue()));
                }
            }
            return null;
        }
        return null;
    }

    /** 字符字面量文本（可能带引号或转义）→ Character；不可识别返回 null。 */
    private static Character unescapeCharLiteral(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        String value = raw;
        if (value.length() >= 3 && value.startsWith("'") && value.endsWith("'")) {
            value = value.substring(1, value.length() - 1);
        }
        if (value.isEmpty()) {
            return null;
        }
        if (value.startsWith("\\") && value.length() >= 2) {
            switch (value.charAt(1)) {
                case 'n': return Character.valueOf('\n');
                case 't': return Character.valueOf('\t');
                case 'r': return Character.valueOf('\r');
                case '\\': return Character.valueOf('\\');
                case '\'': return Character.valueOf('\'');
                case '"': return Character.valueOf('"');
                default: return null;
            }
        }
        if (value.length() == 1) {
            return Character.valueOf(value.charAt(0));
        }
        return null;
    }

    /**
     * 布尔常量求值：字面量 / 逻辑非 / 逻辑与或（短路语义）/ 数值比较（==、!=、>、<、>=、<=）。
     * 比较两侧走 {@link #evalConstLong}（数值口径）；任一侧不可求值返回 null。
     */
    private Boolean evalConstBool(com.github.javaparser.ast.expr.Expression expr,
                                  Map<String, Long> intConstants) {
        if (expr == null) {
            return null;
        }
        if (expr.isBooleanLiteralExpr()) {
            return Boolean.valueOf(expr.asBooleanLiteralExpr().getValue());
        }
        if (expr.isEnclosedExpr()) {
            return evalConstBool(expr.asEnclosedExpr().getInner(), intConstants);
        }
        if (expr.isUnaryExpr()
                && expr.asUnaryExpr().getOperator() == com.github.javaparser.ast.expr.UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
            Boolean value = evalConstBool(expr.asUnaryExpr().getExpression(), intConstants);
            return value == null ? null : Boolean.valueOf(!value.booleanValue());
        }
        if (expr.isBinaryExpr()) {
            com.github.javaparser.ast.expr.BinaryExpr binary = expr.asBinaryExpr();
            switch (binary.getOperator()) {
                case AND: {
                    Boolean left = evalConstBool(binary.getLeft(), intConstants);
                    Boolean right = evalConstBool(binary.getRight(), intConstants);
                    if (Boolean.FALSE.equals(left) || Boolean.FALSE.equals(right)) {
                        return Boolean.FALSE;
                    }
                    return left != null && right != null ? Boolean.valueOf(left.booleanValue() && right.booleanValue()) : null;
                }
                case OR: {
                    Boolean left = evalConstBool(binary.getLeft(), intConstants);
                    Boolean right = evalConstBool(binary.getRight(), intConstants);
                    if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) {
                        return Boolean.TRUE;
                    }
                    return left != null && right != null ? Boolean.valueOf(left.booleanValue() || right.booleanValue()) : null;
                }
                case EQUALS:
                case NOT_EQUALS:
                case GREATER:
                case GREATER_EQUALS:
                case LESS:
                case LESS_EQUALS: {
                    Long left = evalConstLong(binary.getLeft(), intConstants);
                    Long right = evalConstLong(binary.getRight(), intConstants);
                    if (left == null || right == null) {
                        return null;
                    }
                    int compare = Long.compare(left.longValue(), right.longValue());
                    switch (binary.getOperator()) {
                        case EQUALS: return Boolean.valueOf(compare == 0);
                        case NOT_EQUALS: return Boolean.valueOf(compare != 0);
                        case GREATER: return Boolean.valueOf(compare > 0);
                        case GREATER_EQUALS: return Boolean.valueOf(compare >= 0);
                        case LESS: return Boolean.valueOf(compare < 0);
                        default: return Boolean.valueOf(compare <= 0);
                    }
                }
                default:
                    return null;
            }
        }
        return null;
    }
    

    
    /**
     * 从表达式中提取变量
     */
    private List<String> extractVariablesFromExpression(String expression) {
        List<String> variables = new ArrayList<>();
        
        if (expression == null || expression.trim().isEmpty()) {
            return variables;
        }
        
        // 构建完整的Java代码以便解析
        String fullCode = "public class Dummy {\n" +
                         "    public void dummy() {\n" +
                         "        " + expression + ";\n" +
                         "    }\n" +
                         "}";
        
        try {
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 遍历所有类型声明
                    for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                        // 遍历所有成员
                        for (com.github.javaparser.ast.body.BodyDeclaration<?> member : typeDecl.getMembers()) {
                            if (member.isMethodDeclaration()) {
                                com.github.javaparser.ast.body.MethodDeclaration md = member.asMethodDeclaration();
                                if (md.getBody().isPresent()) {
                                    // 遍历方法体中的所有语句
                                    for (com.github.javaparser.ast.stmt.Statement stmt : md.getBody().get().getStatements()) {
                                        if (stmt.isExpressionStmt()) {
                                            com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
                                            // 提取表达式中的变量
                                            variables.addAll(extractVariablesFromExpression(exprStmt.getExpression()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                log.warn("Failed to parse expression with AST: {}", expression);
            }
        } catch (Exception e) {
            log.error("Error extracting variables from expression with AST", e);
        }
        
        return variables;
    }
    
    /**
     * 检查是否是Java关键字
     */
    private boolean isKeyword(String word) {
        Set<String> keywords = new HashSet<>(Arrays.asList(
            "public", "private", "protected", "static", "final", "class", "interface",
            "extends", "implements", "if", "else", "for", "while", "do", "switch", "case",
            "default", "return", "void", "int", "long", "float", "double", "boolean",
            "char", "byte", "short", "true", "false", "null"
        ));
        return keywords.contains(word);
    }
    
    /**
     * 检查是否是字面量
     */
    private boolean isLiteral(String word) {
        // 简单检查数字字面量
        return word.matches("\\d+(\\.\\d+)?");
    }
    

    
    /**
     * 检测Spring Boot中获取参数的方法
     */
    private void detectSpringBootParameters(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 1. 检测HttpServletRequest的getParameter方法
        detectServletRequestParameters(method, body, taintSources, variables);
        
        // 2. 检测@RequestParam注解的参数
        detectRequestParamAnnotations(method, body, taintSources, variables);
        
        // 3. 检测@PathVariable注解的参数
        detectPathVariableAnnotations(method, body, taintSources, variables);
        
        // 4. 检测@RequestBody注解的参数
        detectRequestBodyAnnotations(method, body, taintSources, variables);
        
        // 5. 检测@ModelAttribute注解的参数
        detectModelAttributeAnnotations(method, body, taintSources, variables);
    }
    
    /**
     * 检测ServletRequest相关的参数获取方法
     */
    private void detectServletRequestParameters(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        if (body == null) {
            return;
        }
        
        // 构建完整的Java代码以便解析
        String fullCode = "public class Dummy {\n" +
                         "    public " + method.getReturnType() + " " + method.getName() + "() {\n" +
                         body + "\n" +
                         "    }\n" +
                         "}";
        
        try {
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 遍历所有类型声明
                    for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                        // 遍历所有成员
                        for (com.github.javaparser.ast.body.BodyDeclaration<?> member : typeDecl.getMembers()) {
                            if (member.isMethodDeclaration()) {
                                com.github.javaparser.ast.body.MethodDeclaration md = member.asMethodDeclaration();
                                if (md.getBody().isPresent()) {
                                    // 遍历方法体中的所有语句
                                    for (com.github.javaparser.ast.stmt.Statement stmt : md.getBody().get().getStatements()) {
                                        detectServletRequestMethodCalls(stmt, method, taintSources, variables);
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                log.warn("Failed to parse method body with AST for detecting ServletRequest parameters");
            }
        } catch (Exception e) {
            log.error("Error detecting ServletRequest parameters with AST", e);
        }
    }
    
    /**
     * 检测ServletRequest相关的方法调用
     */
    private void detectServletRequestMethodCalls(com.github.javaparser.ast.stmt.Statement stmt, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 处理表达式语句
        if (stmt.isExpressionStmt()) {
            com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
            processServletRequestExpression(exprStmt.getExpression(), method, taintSources, variables, stmt);
        }
        // 处理其他类型的语句
        else if (stmt.isIfStmt()) {
            com.github.javaparser.ast.stmt.IfStmt ifStmt = stmt.asIfStmt();
            processServletRequestExpression(ifStmt.getCondition(), method, taintSources, variables, stmt);
            if (ifStmt.getThenStmt().isBlockStmt()) {
                for (com.github.javaparser.ast.stmt.Statement thenStmt : ifStmt.getThenStmt().asBlockStmt().getStatements()) {
                    detectServletRequestMethodCalls(thenStmt, method, taintSources, variables);
                }
            } else {
                detectServletRequestMethodCalls(ifStmt.getThenStmt(), method, taintSources, variables);
            }
            if (ifStmt.getElseStmt().isPresent()) {
                if (ifStmt.getElseStmt().get().isBlockStmt()) {
                    for (com.github.javaparser.ast.stmt.Statement elseStmt : ifStmt.getElseStmt().get().asBlockStmt().getStatements()) {
                        detectServletRequestMethodCalls(elseStmt, method, taintSources, variables);
                    }
                } else {
                    detectServletRequestMethodCalls(ifStmt.getElseStmt().get(), method, taintSources, variables);
                }
            }
        }
        else if (stmt.isForStmt()) {
            com.github.javaparser.ast.stmt.ForStmt forStmt = stmt.asForStmt();
            for (com.github.javaparser.ast.expr.Expression expr : forStmt.getInitialization()) {
                processServletRequestExpression(expr, method, taintSources, variables, stmt);
            }
            if (forStmt.getCompare().isPresent()) {
                processServletRequestExpression(forStmt.getCompare().get(), method, taintSources, variables, stmt);
            }
            for (com.github.javaparser.ast.expr.Expression expr : forStmt.getUpdate()) {
                processServletRequestExpression(expr, method, taintSources, variables, stmt);
            }
            if (forStmt.getBody().isBlockStmt()) {
                for (com.github.javaparser.ast.stmt.Statement bodyStmt : forStmt.getBody().asBlockStmt().getStatements()) {
                    detectServletRequestMethodCalls(bodyStmt, method, taintSources, variables);
                }
            } else {
                detectServletRequestMethodCalls(forStmt.getBody(), method, taintSources, variables);
            }
        }
        else if (stmt.isWhileStmt()) {
            com.github.javaparser.ast.stmt.WhileStmt whileStmt = stmt.asWhileStmt();
            processServletRequestExpression(whileStmt.getCondition(), method, taintSources, variables, stmt);
            if (whileStmt.getBody().isBlockStmt()) {
                for (com.github.javaparser.ast.stmt.Statement bodyStmt : whileStmt.getBody().asBlockStmt().getStatements()) {
                    detectServletRequestMethodCalls(bodyStmt, method, taintSources, variables);
                }
            } else {
                detectServletRequestMethodCalls(whileStmt.getBody(), method, taintSources, variables);
            }
        }
        else if (stmt.isDoStmt()) {
            com.github.javaparser.ast.stmt.DoStmt doStmt = stmt.asDoStmt();
            if (doStmt.getBody().isBlockStmt()) {
                for (com.github.javaparser.ast.stmt.Statement bodyStmt : doStmt.getBody().asBlockStmt().getStatements()) {
                    detectServletRequestMethodCalls(bodyStmt, method, taintSources, variables);
                }
            } else {
                detectServletRequestMethodCalls(doStmt.getBody(), method, taintSources, variables);
            }
            processServletRequestExpression(doStmt.getCondition(), method, taintSources, variables, stmt);
        }
        else if (stmt.isBlockStmt()) {
            for (com.github.javaparser.ast.stmt.Statement blockStmt : stmt.asBlockStmt().getStatements()) {
                detectServletRequestMethodCalls(blockStmt, method, taintSources, variables);
            }
        }
    }
    
    /**
     * 处理表达式，检测ServletRequest相关的方法调用
     */
    private void processServletRequestExpression(com.github.javaparser.ast.expr.Expression expr, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables, com.github.javaparser.ast.stmt.Statement stmt) {
        // 处理方法调用表达式
        if (expr.isMethodCallExpr()) {
            com.github.javaparser.ast.expr.MethodCallExpr methodCall = expr.asMethodCallExpr();
            if (methodCall.getScope().isPresent()) {
                com.github.javaparser.ast.expr.Expression scope = methodCall.getScope().get();
                if (scope.isNameExpr()) {
                    String scopeName = scope.asNameExpr().getNameAsString();
                    if (scopeName.equals("request") || scopeName.equals("req")) {
                        String methodName = methodCall.getNameAsString();
                        if (methodName.equals("getParameter")) {
                            // 检测getParameter方法
                            processGetParameterCall(methodCall, method, taintSources, variables, stmt);
                        } else if (methodName.equals("getParameterValues")) {
                            // 检测getParameterValues方法
                            processGetParameterValuesCall(methodCall, method, taintSources, variables, stmt);
                        } else if (methodName.equals("getHeader")) {
                            // 检测getHeader方法
                            processGetHeaderCall(methodCall, method, taintSources, variables, stmt);
                        }
                    }
                }
            }
        }
        // 处理赋值表达式
        else if (expr.isAssignExpr()) {
            com.github.javaparser.ast.expr.AssignExpr assignExpr = expr.asAssignExpr();
            processServletRequestExpression(assignExpr.getValue(), method, taintSources, variables, stmt);
        }
    }
    
    /**
     * 处理getParameter方法调用
     */
    private void processGetParameterCall(com.github.javaparser.ast.expr.MethodCallExpr methodCall, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables, com.github.javaparser.ast.stmt.Statement stmt) {
        if (!methodCall.getArguments().isEmpty()) {
            com.github.javaparser.ast.expr.Expression argExpr = methodCall.getArguments().get(0);
            String paramName = extractParamNameFromExpr(argExpr);
            int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
            
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(paramName)
                    .description("HTTP request parameter")
                    .location(CodeLocation.builder()
                            .line(line)
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 尝试提取赋值的变量名
            String variableName = extractVariableNameFromStmt(stmt);
            if (variableName != null) {
                TaintVariable variable = TaintVariable.builder()
                        .name(variableName)
                        .type("String")
                        .tainted(true)
                        .source(source)
                        .location(CodeLocation.builder()
                                .line(line)
                                .column(0)
                                .methodName(method.getName())
                                .build())
                        .scope(TaintVariable.Scope.LOCAL)
                        .build();
                variables.add(variable);
            }
        }
    }
    
    /**
     * 处理getParameterValues方法调用
     */
    private void processGetParameterValuesCall(com.github.javaparser.ast.expr.MethodCallExpr methodCall, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables, com.github.javaparser.ast.stmt.Statement stmt) {
        if (!methodCall.getArguments().isEmpty()) {
            com.github.javaparser.ast.expr.Expression argExpr = methodCall.getArguments().get(0);
            String paramName = extractParamNameFromExpr(argExpr);
            int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
            
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(paramName)
                    .description("HTTP request parameters")
                    .location(CodeLocation.builder()
                            .line(line)
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 尝试提取赋值的变量名
            String variableName = extractVariableNameFromStmt(stmt);
            if (variableName != null) {
                TaintVariable variable = TaintVariable.builder()
                        .name(variableName)
                        .type("String[]")
                        .tainted(true)
                        .source(source)
                        .location(CodeLocation.builder()
                                .line(line)
                                .column(0)
                                .methodName(method.getName())
                                .build())
                        .scope(TaintVariable.Scope.LOCAL)
                        .build();
                variables.add(variable);
            }
        }
    }
    
    /**
     * 处理getHeader方法调用
     */
    private void processGetHeaderCall(com.github.javaparser.ast.expr.MethodCallExpr methodCall, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables, com.github.javaparser.ast.stmt.Statement stmt) {
        if (!methodCall.getArguments().isEmpty()) {
            com.github.javaparser.ast.expr.Expression argExpr = methodCall.getArguments().get(0);
            String headerName = extractParamNameFromExpr(argExpr);
            int line = toRealLine(stmt.getBegin().map(p -> p.line).orElse(method.getStartLine()), method);
            
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_HEADER)
                    .name(headerName)
                    .description("HTTP request header")
                    .location(CodeLocation.builder()
                            .line(line)
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 尝试提取赋值的变量名
            String variableName = extractVariableNameFromStmt(stmt);
            if (variableName != null) {
                TaintVariable variable = TaintVariable.builder()
                        .name(variableName)
                        .type("String")
                        .tainted(true)
                        .source(source)
                        .location(CodeLocation.builder()
                                .line(line)
                                .column(0)
                                .methodName(method.getName())
                                .build())
                        .scope(TaintVariable.Scope.LOCAL)
                        .build();
                variables.add(variable);
            }
        }
    }
    
    /**
     * 从表达式中提取参数名
     */
    private String extractParamNameFromExpr(com.github.javaparser.ast.expr.Expression expr) {
        if (expr.isStringLiteralExpr()) {
            return expr.asStringLiteralExpr().asString();
        } else if (expr.isNameExpr()) {
            return expr.asNameExpr().getNameAsString();
        }
        return "unknown";
    }
    
    /**
     * 从语句中提取变量名
     */
    private String extractVariableNameFromStmt(com.github.javaparser.ast.stmt.Statement stmt) {
        if (stmt.isExpressionStmt()) {
            com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
            if (exprStmt.getExpression().isAssignExpr()) {
                com.github.javaparser.ast.expr.AssignExpr assignExpr = exprStmt.getExpression().asAssignExpr();
                if (assignExpr.getTarget().isNameExpr()) {
                    return assignExpr.getTarget().asNameExpr().getNameAsString();
                }
            } else if (exprStmt.getExpression().isVariableDeclarationExpr()) {
                com.github.javaparser.ast.expr.VariableDeclarationExpr varDeclExpr = exprStmt.getExpression().asVariableDeclarationExpr();
                if (!varDeclExpr.getVariables().isEmpty()) {
                    return varDeclExpr.getVariables().get(0).getNameAsString();
                }
            }
        }
        return null;
    }
    
    /**
     * 检测@RequestParam注解的参数
     */
    private void detectRequestParamAnnotations(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 从方法参数中检测@RequestParam注解
        for (ParameterInfo param : method.getParameters()) {
            // 这里简化处理，实际需要解析注解
            // 假设所有参数都可能是请求参数
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(param.getName())
                    .description("@RequestParam parameter")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 创建对应的污点变量
            TaintVariable variable = TaintVariable.builder()
                    .name(param.getName())
                    .type(param.getType())
                    .tainted(true)
                    .source(source)
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .scope(TaintVariable.Scope.PARAMETER)
                    .build();
            variables.add(variable);
        }
    }
    
    /**
     * 检测@PathVariable注解的参数
     */
    private void detectPathVariableAnnotations(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 从方法参数中检测@PathVariable注解
        for (ParameterInfo param : method.getParameters()) {
            // 这里简化处理，实际需要解析注解
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(param.getName())
                    .description("@PathVariable parameter")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 创建对应的污点变量
            TaintVariable variable = TaintVariable.builder()
                    .name(param.getName())
                    .type(param.getType())
                    .tainted(true)
                    .source(source)
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .scope(TaintVariable.Scope.PARAMETER)
                    .build();
            variables.add(variable);
        }
    }
    
    /**
     * 检测@RequestBody注解的参数
     */
    private void detectRequestBodyAnnotations(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 从方法参数中检测@RequestBody注解
        for (ParameterInfo param : method.getParameters()) {
            // 这里简化处理，实际需要解析注解
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_BODY)
                    .name(param.getName())
                    .description("@RequestBody parameter")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 创建对应的污点变量
            TaintVariable variable = TaintVariable.builder()
                    .name(param.getName())
                    .type(param.getType())
                    .tainted(true)
                    .source(source)
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .scope(TaintVariable.Scope.PARAMETER)
                    .build();
            variables.add(variable);
        }
    }
    
    /**
     * 检测@ModelAttribute注解的参数
     */
    private void detectModelAttributeAnnotations(MethodInfo method, String body, List<TaintSource> taintSources, List<TaintVariable> variables) {
        // 从方法参数中检测@ModelAttribute注解
        for (ParameterInfo param : method.getParameters()) {
            // 这里简化处理，实际需要解析注解
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(param.getName())
                    .description("@ModelAttribute parameter")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            taintSources.add(source);
            
            // 创建对应的污点变量
            TaintVariable variable = TaintVariable.builder()
                    .name(param.getName())
                    .type(param.getType())
                    .tainted(true)
                    .source(source)
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .scope(TaintVariable.Scope.PARAMETER)
                    .build();
            variables.add(variable);
        }
    }
    
    /**
     * 提取参数名
     */
    private String extractParamName(String paramExpression) {
        // 构建完整的Java代码以便解析
        String fullCode = "public class Dummy {\n" +
                         "    public void dummy() {\n" +
                         "        String param = " + paramExpression + ";\n" +
                         "    }\n" +
                         "}";
        
        try {
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 遍历所有类型声明
                    for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                        // 遍历所有成员
                        for (com.github.javaparser.ast.body.BodyDeclaration<?> member : typeDecl.getMembers()) {
                            if (member.isMethodDeclaration()) {
                                com.github.javaparser.ast.body.MethodDeclaration md = member.asMethodDeclaration();
                                if (md.getBody().isPresent()) {
                                    // 遍历方法体中的所有语句
                                    for (com.github.javaparser.ast.stmt.Statement stmt : md.getBody().get().getStatements()) {
                                        if (stmt.isExpressionStmt()) {
                                            com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
                                            if (exprStmt.getExpression().isVariableDeclarationExpr()) {
                                                com.github.javaparser.ast.expr.VariableDeclarationExpr varDeclExpr = exprStmt.getExpression().asVariableDeclarationExpr();
                                                if (!varDeclExpr.getVariables().isEmpty()) {
                                                    com.github.javaparser.ast.expr.Expression initExpr = varDeclExpr.getVariables().get(0).getInitializer().orElse(null);
                                                    if (initExpr != null) {
                                                        if (initExpr.isStringLiteralExpr()) {
                                                            return initExpr.asStringLiteralExpr().asString();
                                                        } else if (initExpr.isNameExpr()) {
                                                            return initExpr.asNameExpr().getNameAsString();
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                log.warn("Failed to parse parameter expression with AST: {}", paramExpression);
            }
        } catch (Exception e) {
            log.error("Error extracting parameter name with AST", e);
        }
        
        // 简单处理作为回退
        return paramExpression.replaceAll("['\\\"](.*?)['\\\"]", "$1").trim();
    }
    
    /**
     * 提取变量名
     */
    private String extractVariableName(String body, int matchEnd) {
        // 构建完整的Java代码以便解析
        String fullCode = "public class Dummy {\n" +
                         "    public void dummy() {\n" +
                         body + "\n" +
                         "    }\n" +
                         "}";
        
        try {
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(fullCode);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null && !cu.getTypes().isEmpty()) {
                    // 遍历所有类型声明
                    for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                        // 遍历所有成员
                        for (com.github.javaparser.ast.body.BodyDeclaration<?> member : typeDecl.getMembers()) {
                            if (member.isMethodDeclaration()) {
                                com.github.javaparser.ast.body.MethodDeclaration md = member.asMethodDeclaration();
                                if (md.getBody().isPresent()) {
                                    // 遍历方法体中的所有语句
                                    for (com.github.javaparser.ast.stmt.Statement stmt : md.getBody().get().getStatements()) {
                                        // 计算语句的位置
                                        int stmtStart = stmt.getBegin().map(p -> p.line).orElse(0);
                                        int stmtEnd = stmt.getEnd().map(p -> p.line).orElse(0);
                                        
                                        // 找到包含匹配结束位置的语句
                                        if (stmtStart <= matchEnd && matchEnd <= stmtEnd) {
                                            if (stmt.isExpressionStmt()) {
                                                com.github.javaparser.ast.stmt.ExpressionStmt exprStmt = stmt.asExpressionStmt();
                                                if (exprStmt.getExpression().isAssignExpr()) {
                                                    com.github.javaparser.ast.expr.AssignExpr assignExpr = exprStmt.getExpression().asAssignExpr();
                                                    if (assignExpr.getTarget().isNameExpr()) {
                                                        return assignExpr.getTarget().asNameExpr().getNameAsString();
                                                    }
                                                } else if (exprStmt.getExpression().isVariableDeclarationExpr()) {
                                                    com.github.javaparser.ast.expr.VariableDeclarationExpr varDeclExpr = exprStmt.getExpression().asVariableDeclarationExpr();
                                                    if (!varDeclExpr.getVariables().isEmpty()) {
                                                        return varDeclExpr.getVariables().get(0).getNameAsString();
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                log.warn("Failed to parse method body with AST for extracting variable name");
            }
        } catch (Exception e) {
            log.error("Error extracting variable name with AST", e);
        }
        
        // 简单处理作为回退
        return "var" + System.currentTimeMillis();
    }

    /**
     * 解析依赖关系
     */
    private Map<String, List<String>> parseDependencies(String code) {
        Map<String, List<String>> dependencies = new HashMap<>();
        List<String> imports = new ArrayList<>();
        
        try {
            // 使用JavaParser解析代码
            JavaParser parser = JavaParsers.light();
            com.github.javaparser.ParseResult<CompilationUnit> parseResult = parser.parse(code);
            
            if (parseResult.isSuccessful()) {
                CompilationUnit cu = parseResult.getResult().orElse(null);
                if (cu != null) {
                    // 提取所有import语句
                    for (com.github.javaparser.ast.ImportDeclaration importDecl : cu.getImports()) {
                        imports.add(importDecl.getNameAsString());
                    }
                }
            } else {
                log.warn("Failed to parse code with AST for parsing dependencies");
            }
        } catch (Exception e) {
            log.error("Error parsing dependencies with JavaParser", e);
        }

        dependencies.put("imports", imports);
        return dependencies;
    }

    /**
     * ASM类访问者，用于解析字节码
     */
    private static class BytecodeClassVisitor extends ClassVisitor {
        private final List<MethodInfo> methods;
        private final List<FieldInfo> fields;
        private final List<TaintSource> taintSources;
        private final List<TaintVariable> variables;

        public BytecodeClassVisitor(int api, List<MethodInfo> methods, List<FieldInfo> fields, List<TaintSource> taintSources, List<TaintVariable> variables) {
            super(api);
            this.methods = methods;
            this.fields = fields;
            this.taintSources = taintSources;
            this.variables = variables;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodInfo method = new MethodInfo();
            method.setName(name);
            method.setSignature(name + descriptor);
            method.setReturnType(descriptor.substring(0, descriptor.indexOf('(')));

            // 解析参数
            List<ParameterInfo> parameters = parseMethodParameters(descriptor);
            method.setParameters(parameters);

            methods.add(method);

            return new BytecodeMethodVisitor(api, null, method, taintSources, variables);
        }

        @Override
        public org.objectweb.asm.FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
            FieldInfo field = new FieldInfo();
            field.setName(name);
            field.setType(descriptor);
            field.setStatic((access & Opcodes.ACC_STATIC) != 0);
            field.setTainted(false);

            fields.add(field);
            return null;
        }

        /**
         * 解析方法参数
         */
        private List<ParameterInfo> parseMethodParameters(String descriptor) {
            List<ParameterInfo> parameters = new ArrayList<>();
            String paramPart = descriptor.substring(descriptor.indexOf('(') + 1, descriptor.indexOf(')'));

            // 简单的参数解析，实际需要更复杂的处理
            if (!paramPart.isEmpty()) {
                int paramIndex = 0;
                while (!paramPart.isEmpty()) {
                    ParameterInfo param = new ParameterInfo();
                    param.setName("param" + paramIndex);
                    param.setType("Object"); // 简化处理
                    param.setTainted(false);
                    parameters.add(param);
                    paramIndex++;

                    // 简单跳过参数类型描述符
                    if (paramPart.startsWith("L")) {
                        int endIndex = paramPart.indexOf(';');
                        if (endIndex != -1) {
                            paramPart = paramPart.substring(endIndex + 1);
                        } else {
                            break;
                        }
                    } else {
                        // 基本类型
                        paramPart = paramPart.substring(1);
                    }
                }
            }

            return parameters;
        }
    }

    /**
     * ASM方法访问者，用于解析方法字节码
     */
    private static class BytecodeMethodVisitor extends MethodVisitor {
        private final MethodInfo method;
        private final List<TaintSource> taintSources;
        private final List<TaintVariable> variables;

        public BytecodeMethodVisitor(int api, MethodVisitor mv, MethodInfo method, List<TaintSource> taintSources, List<TaintVariable> variables) {
            super(api, mv);
            this.method = method;
            this.taintSources = taintSources;
            this.variables = variables;
        }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            // 检测用户输入方法
            if (isUserInputMethod(owner, name, descriptor)) {
                TaintSource source = TaintSource.builder()
                        .type(TaintSource.SourceType.HTTP_PARAMETER)
                        .name(name)
                        .description("User input from " + owner + "." + name)
                        .location(CodeLocation.builder()
                                .line(0)
                                .column(0)
                                .methodName(method.getName())
                                .build())
                        .build();
                taintSources.add(source);
            }
        }

        /**
         * 检测是否是用户输入方法
         */
        private boolean isUserInputMethod(String owner, String name, String descriptor) {
            return (owner.equals("javax/servlet/http/HttpServletRequest") && name.equals("getParameter")) ||
                   (owner.equals("javax/servlet/ServletRequest") && name.equals("getParameter")) ||
                   (owner.equals("javax/servlet/http/HttpServletRequest") && name.equals("getHeader")) ||
                   (owner.equals("javax/servlet/http/HttpServletRequest") && name.equals("getQueryString"));
        }
    }


}
