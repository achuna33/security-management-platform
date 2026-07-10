package com.codeaudit.code_audit_backend.audit.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import lombok.extern.slf4j.Slf4j;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 污点分析器
 * 用于识别污点来源和分析传播路径
 */
@Slf4j
public class TaintAnalyzer {
    private final TaintTracker taintTracker;
    private final CodeParser codeParser;

    public TaintAnalyzer() {
        this.taintTracker = new DefaultTaintTracker();
        this.codeParser = new DefaultCodeParser();
        this.taintTracker.initialize();
    }

    /**
     * 分析代码中的污点来源和传播路径
     * @param code 代码字符串
     * @return 分析结果
     */
    public TaintAnalysisResult analyzeCode(String code) {
        log.info("开始分析代码中的污点来源和传播路径");

        // 解析代码
        CodeParser.ParseResult parseResult = codeParser.parseSourceCode(code);

        // 识别污点来源
        List<TaintSource> sources = identifyTaintSources(parseResult);

        // 分析传播路径
        List<TaintPath> paths = analyzePropagationPaths(parseResult, sources);

        // 检测漏洞
        List<TaintVulnerability> vulnerabilities = detectVulnerabilities(parseResult, paths);

        // 构建分析结果
        TaintAnalysisResult result = TaintAnalysisResult.builder()
                .sources(sources)
                .paths(paths)
                .vulnerabilities(vulnerabilities)
                .variables(taintTracker.getTaintedVariables())
                .build();

        log.info("代码分析完成，检测到 {} 个污点来源，{} 条传播路径，{} 个漏洞", 
                sources.size(), paths.size(), vulnerabilities.size());

        return result;
    }

    /**
     * 识别污点来源
     * @param parseResult 解析结果
     * @return 污点来源列表
     */
    private List<TaintSource> identifyTaintSources(CodeParser.ParseResult parseResult) {
        List<TaintSource> sources = new ArrayList<>();

        // 从解析结果中获取污点来源
        if (parseResult.getTaintSources() != null) {
            sources.addAll(parseResult.getTaintSources());
        }

        // 进一步分析方法参数
        if (parseResult.getMethods() != null) {
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                analyzeMethodParameters(method, sources);
                analyzeMethodBody(method, sources);
            }
        }

        // 标记所有污点来源
        for (TaintSource source : sources) {
            taintTracker.markSource(source);
        }

        return sources;
    }

    /**
     * 分析方法参数
     * @param method 方法信息
     * @param sources 污点来源列表
     */
    private void analyzeMethodParameters(CodeParser.MethodInfo method, List<TaintSource> sources) {
        if (method.getParameters() != null) {
            for (CodeParser.ParameterInfo param : method.getParameters()) {
                // 检查是否是HTTP请求参数
                if (isHttpRequestParameter(param)) {
                    TaintSource source = TaintSource.builder()
                            .type(TaintSource.SourceType.HTTP_PARAMETER)
                            .name(param.getName())
                            .description("HTTP request parameter")
                            .location(CodeLocation.builder()
                                    .line(method.getStartLine())
                                    .column(0)
                                    .methodName(method.getName())
                                    .build())
                            .build();
                    sources.add(source);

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
                    // 标记为污点变量
                    variable.markAsTainted(source);
                }
            }
        }
    }

    /**
     * 分析方法体
     * @param method 方法信息
     * @param sources 污点来源列表
     */
    private void analyzeMethodBody(CodeParser.MethodInfo method, List<TaintSource> sources) {
        if (method.getBody() == null) {
            return;
        }

        String body = method.getBody();

        // 检测HTTP请求参数获取
        detectHttpRequestParameters(body, method, sources);

        // 检测其他污点来源
        detectOtherTaintSources(body, method, sources);
    }

    /**
     * 检测HTTP请求参数获取
     * @param body 方法体
     * @param method 方法信息
     * @param sources 污点来源列表
     */
    private void detectHttpRequestParameters(String body, CodeParser.MethodInfo method, List<TaintSource> sources) {
        // 检测request.getParameter()
        Pattern paramPattern = Pattern.compile("request\\.getParameter\\(.*?\\)");
        Matcher paramMatcher = paramPattern.matcher(body);

        while (paramMatcher.find()) {
            String paramName = "param";
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name(paramName)
                    .description("HTTP request parameter")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            sources.add(source);
        }

        // 检测request.getHeader()
        Pattern headerPattern = Pattern.compile("request\\.getHeader\\(.*?\\)");
        Matcher headerMatcher = headerPattern.matcher(body);

        while (headerMatcher.find()) {
            String headerName = "header";
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_HEADER)
                    .name(headerName)
                    .description("HTTP request header")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            sources.add(source);
        }

        // 检测request.getInputStream()
        if (body.contains("request.getInputStream()") || body.contains("req.getInputStream()")) {
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_BODY)
                    .name("requestBody")
                    .description("HTTP request body")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            sources.add(source);
        }
    }

    /**
     * 检测其他污点来源
     * @param body 方法体
     * @param method 方法信息
     * @param sources 污点来源列表
     */
    private void detectOtherTaintSources(String body, CodeParser.MethodInfo method, List<TaintSource> sources) {
        // 检测环境变量获取
        if (body.contains("System.getenv(")) {
            Pattern envPattern = Pattern.compile("System\\.getenv\\(.*?\\)");
            Matcher envMatcher = envPattern.matcher(body);

            while (envMatcher.find()) {
                String envName = "env";
                TaintSource source = TaintSource.builder()
                        .type(TaintSource.SourceType.ENVIRONMENT_VARIABLE)
                        .name(envName)
                        .description("Environment variable")
                        .location(CodeLocation.builder()
                                .line(method.getStartLine())
                                .column(0)
                                .methodName(method.getName())
                                .build())
                        .build();
                sources.add(source);
            }
        }

        // 检测文件输入
        if (body.contains("FileInputStream(") || body.contains("BufferedReader(") || body.contains("Scanner(")) {
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.FILE_INPUT)
                    .name("fileInput")
                    .description("File input")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .build();
            sources.add(source);
        }
    }

    /**
     * 分析传播路径
     * @param parseResult 解析结果
     * @param sources 污点来源列表
     * @return 传播路径列表
     */
    private List<TaintPath> analyzePropagationPaths(CodeParser.ParseResult parseResult, List<TaintSource> sources) {
        List<TaintPath> paths = new ArrayList<>();

        if (parseResult.getMethods() != null) {
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                List<TaintVariable> variables = taintTracker.analyzeMethod(method.getSignature(), method.getBody());
                
                // 分析变量之间的传播
                for (int i = 0; i < variables.size(); i++) {
                    TaintVariable var1 = variables.get(i);
                    if (var1.isTainted()) {
                        for (int j = i + 1; j < variables.size(); j++) {
                            TaintVariable var2 = variables.get(j);
                            taintTracker.trackPropagation(var1, var2);
                            
                            // 获取传播路径
                            List<TaintPath> varPaths = taintTracker.getTaintPaths(var2);
                            paths.addAll(varPaths);
                        }
                    }
                }
            }
        }

        return paths;
    }

    /**
     * 检测漏洞
     * @param parseResult 解析结果
     * @param paths 传播路径列表
     * @return 漏洞列表
     */
    private List<TaintVulnerability> detectVulnerabilities(CodeParser.ParseResult parseResult, List<TaintPath> paths) {
        List<TaintVulnerability> vulnerabilities = new ArrayList<>();

        if (parseResult.getMethods() != null) {
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                // 分析方法体中的敏感操作
                List<TaintSink> sinks = identifyTaintSinks(method);
                
                // 检测每个敏感操作
                for (TaintSink sink : sinks) {
                    // 解析方法中的变量
                    List<TaintVariable> variables = taintTracker.analyzeMethod(method.getSignature(), method.getBody());
                    
                    // 检测漏洞
                    List<TaintVulnerability> methodVulnerabilities = taintTracker.detectVulnerabilities(sink, variables);
                    vulnerabilities.addAll(methodVulnerabilities);
                }
            }
        }

        return vulnerabilities;
    }

    /**
     * 识别敏感操作
     * @param method 方法信息
     * @return 敏感操作列表
     */
    private List<TaintSink> identifyTaintSinks(CodeParser.MethodInfo method) {
        List<TaintSink> sinks = new ArrayList<>();

        if (method.getBody() == null) {
            return sinks;
        }

        String body = method.getBody();

        // 检测SQL执行操作
        if (body.contains("executeQuery(") || body.contains("executeUpdate(") || body.contains("execute(")) {
            TaintSink sink = TaintSink.builder()
                    .type(TaintSink.SinkType.SQL_EXECUTION)
                    .name("SQL Execution")
                    .description("SQL execution operation")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .severity(TaintSink.Severity.HIGH)
                    .build();
            sinks.add(sink);
        }

        // 检测命令执行操作
        if (body.contains("Runtime.getRuntime().exec(") || body.contains("ProcessBuilder")) {
            TaintSink sink = TaintSink.builder()
                    .type(TaintSink.SinkType.COMMAND_EXECUTION)
                    .name("Command Execution")
                    .description("Command execution operation")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .severity(TaintSink.Severity.CRITICAL)
                    .build();
            sinks.add(sink);
        }

        // 检测文件操作
        if (body.contains("FileOutputStream(") || body.contains("write(") || body.contains("FileWriter")) {
            TaintSink sink = TaintSink.builder()
                    .type(TaintSink.SinkType.FILE_OPERATION)
                    .name("File Operation")
                    .description("File operation")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .severity(TaintSink.Severity.MEDIUM)
                    .build();
            sinks.add(sink);
        }

        // 检测网络请求
        if (body.contains("HttpURLConnection") || body.contains("HttpClient") || body.contains("RestTemplate")) {
            TaintSink sink = TaintSink.builder()
                    .type(TaintSink.SinkType.NETWORK_REQUEST)
                    .name("Network Request")
                    .description("Network request operation")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .severity(TaintSink.Severity.MEDIUM)
                    .build();
            sinks.add(sink);
        }

        // 检测日志记录
        if (body.contains("logger.") || body.contains("System.out.println(") || body.contains("System.err.println(")) {
            TaintSink sink = TaintSink.builder()
                    .type(TaintSink.SinkType.LOGGING)
                    .name("Logging")
                    .description("Logging operation")
                    .location(CodeLocation.builder()
                            .line(method.getStartLine())
                            .column(0)
                            .methodName(method.getName())
                            .build())
                    .severity(TaintSink.Severity.LOW)
                    .build();
            sinks.add(sink);
        }

        return sinks;
    }

    /**
     * 检查是否是HTTP请求参数
     * @param param 参数信息
     * @return 是否是HTTP请求参数
     */
    private boolean isHttpRequestParameter(CodeParser.ParameterInfo param) {
        // 检查参数类型和名称
        return param.getType().equals("HttpServletRequest") || 
               param.getType().equals("ServletRequest") ||
               param.getName().equals("request") ||
               param.getName().equals("req");
    }

    /**
     * 污点分析结果
     */
    @lombok.Builder
    @lombok.Data
    public static class TaintAnalysisResult {
        /**
         * 污点来源列表
         */
        private List<TaintSource> sources;

        /**
         * 传播路径列表
         */
        private List<TaintPath> paths;

        /**
         * 漏洞列表
         */
        private List<TaintVulnerability> vulnerabilities;

        /**
         * 污点变量集合
         */
        private Set<TaintVariable> variables;
    }
}
