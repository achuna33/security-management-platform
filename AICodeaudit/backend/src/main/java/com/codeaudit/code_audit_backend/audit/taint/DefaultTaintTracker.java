package com.codeaudit.code_audit_backend.audit.taint;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 默认污点追踪器实现
 */
@Service
@Slf4j
public class DefaultTaintTracker implements TaintTracker {
    private Set<TaintSource> sources;
    private Set<TaintVariable> variables;
    private List<TaintVulnerability> vulnerabilities;
    private Map<String, List<TaintPath>> pathMap;

    @Override
    public void initialize() {
        sources = new HashSet<>();
        variables = new HashSet<>();
        vulnerabilities = new ArrayList<>();
        pathMap = new HashMap<>();
        log.info("Taint tracker initialized");
    }

    @Override
    public void markSource(TaintSource source) {
        sources.add(source);
        log.debug("Marked taint source: {}", source.getName());
    }

    @Override
    public void trackPropagation(TaintVariable from, TaintVariable to) {
        if (from.isTainted()) {
            to.setTainted(true);
            to.setSource(from.getSource());
            
            // 创建传播路径
            TaintPath path = TaintPath.builder()
                    .id(UUID.randomUUID().toString())
                    .startLocation(from.getLocation())
                    .endLocation(to.getLocation())
                    .steps(new ArrayList<>())
                    .length(1)
                    .build();

            // 添加传播步骤
            TaintPath.PropagationStep step = TaintPath.PropagationStep.builder()
                    .type(TaintPath.PropagationStep.StepType.ASSIGNMENT)
                    .variableName(to.getName())
                    .operation("Assignment from " + from.getName())
                    .location(to.getLocation())
                    .build();
            path.getSteps().add(step);

            // 添加到路径
            to.addPath(path);
            pathMap.computeIfAbsent(to.getName(), k -> new ArrayList<>()).add(path);

            log.debug("Tracked propagation from {} to {}", from.getName(), to.getName());
        }
    }

    @Override
    public List<TaintVariable> analyzeMethod(String methodSignature, String code) {
        List<TaintVariable> methodVariables = new ArrayList<>();
        String[] lines = code.split("\\n");

        for (int lineNumber = 0; lineNumber < lines.length; lineNumber++) {
            String line = lines[lineNumber].trim();
            if (line.isEmpty() || line.startsWith("//")) {
                continue;
            }

            // 分析变量声明和赋值
            analyzeVariableDeclaration(line, lineNumber + 1, methodVariables);
            analyzeVariableAssignment(line, lineNumber + 1, methodVariables);
            analyzeMethodCall(line, lineNumber + 1, methodVariables);
        }

        return methodVariables;
    }

    private void analyzeVariableDeclaration(String line, int lineNumber, List<TaintVariable> variables) {
        // 简单的变量声明分析
        Pattern pattern = Pattern.compile("(final\\s+)?([\\w<>]+)\\s+(\\w+)(\\s*=\\s*(.+))?;");
        Matcher matcher = pattern.matcher(line);

        if (matcher.matches()) {
            String type = matcher.group(2);
            String name = matcher.group(3);
            String initialValue = matcher.group(5);

            TaintVariable variable = TaintVariable.builder()
                    .name(name)
                    .type(type)
                    .tainted(false)
                    .location(CodeLocation.builder()
                            .line(lineNumber)
                            .column(0)
                            .build())
                    .scope(TaintVariable.Scope.LOCAL)
                    .build();

            // 检查初始值是否来自污点来源
            if (initialValue != null) {
                checkTaintSource(initialValue, variable);
            }

            variables.add(variable);
            this.variables.add(variable);
        }
    }

    private void analyzeVariableAssignment(String line, int lineNumber, List<TaintVariable> variables) {
        // 简单的变量赋值分析
        Pattern pattern = Pattern.compile("(\\w+)\\s*=\\s*(.+);");
        Matcher matcher = pattern.matcher(line);

        if (matcher.matches()) {
            String varName = matcher.group(1);
            String value = matcher.group(2);

            // 查找目标变量
            TaintVariable target = findVariable(varName, variables);
            if (target != null) {
                // 查找来源变量
                TaintVariable source = findVariable(value, variables);
                if (source != null) {
                    trackPropagation(source, target);
                } else {
                    // 检查是否来自污点来源
                    checkTaintSource(value, target);
                }
            }
        }
    }

    private void analyzeMethodCall(String line, int lineNumber, List<TaintVariable> variables) {
        // 简单的方法调用分析
        Pattern pattern = Pattern.compile("(\\w+)\\s*=\\s*(\\w+)\\.([\\w<>]+)\\((.*)\\);");
        Matcher matcher = pattern.matcher(line);

        if (matcher.matches()) {
            String varName = matcher.group(1);
            String objName = matcher.group(2);
            String methodName = matcher.group(3);
            String args = matcher.group(4);

            // 查找目标变量
            TaintVariable target = findVariable(varName, variables);
            if (target != null) {
                // 检查参数是否包含污点变量
                String[] arguments = args.split(",");
                for (String arg : arguments) {
                    arg = arg.trim();
                    TaintVariable argVar = findVariable(arg, variables);
                    if (argVar != null && argVar.isTainted()) {
                        target.markAsTainted(argVar.getSource());
                        break;
                    }
                }
            }
        }
    }

    private void checkTaintSource(String value, TaintVariable variable) {
        // 检查是否来自HTTP请求参数
        if (value.contains("request.getParameter") || value.contains("req.getParameter")) {
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_PARAMETER)
                    .name("HTTP Request Parameter")
                    .description("User input from HTTP request")
                    .location(variable.getLocation())
                    .build();
            variable.markAsTainted(source);
            sources.add(source);
        }
        // 检查是否来自HTTP请求体
        else if (value.contains("request.getInputStream") || value.contains("@RequestBody")) {
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_BODY)
                    .name("HTTP Request Body")
                    .description("User input from HTTP request body")
                    .location(variable.getLocation())
                    .build();
            variable.markAsTainted(source);
            sources.add(source);
        }
        // 检查是否来自HTTP请求头
        else if (value.contains("request.getHeader") || value.contains("req.getHeader")) {
            TaintSource source = TaintSource.builder()
                    .type(TaintSource.SourceType.HTTP_HEADER)
                    .name("HTTP Request Header")
                    .description("User input from HTTP request header")
                    .location(variable.getLocation())
                    .build();
            variable.markAsTainted(source);
            sources.add(source);
        }
    }

    private TaintVariable findVariable(String name, List<TaintVariable> variables) {
        for (TaintVariable variable : variables) {
            if (variable.getName().equals(name)) {
                return variable;
            }
        }
        return null;
    }

    @Override
    public List<TaintVulnerability> detectVulnerabilities(TaintSink sink, List<TaintVariable> variables) {
        List<TaintVulnerability> detected = new ArrayList<>();

        for (TaintVariable variable : variables) {
            if (variable.isTainted()) {
                // 检查是否存在漏洞
                if (isVulnerable(sink, variable)) {
                    TaintVulnerability vulnerability = TaintVulnerability.builder()
                            .id(UUID.randomUUID().toString())
                            .type(getVulnerabilityType(sink))
                            .description(getVulnerabilityDescription(sink, variable))
                            .severity(sink.getSeverity().name())
                            .status("open")
                            .detectedTime(LocalDateTime.now())
                            .recommendation(getRecommendation(sink))
                            .source(variable.getSource())
                            .sink(sink)
                            .paths(variable.getPath())
                            .location(sink.getLocation())
                            .impact(getImpact(sink))
                            .build();

                    detected.add(vulnerability);
                    vulnerabilities.add(vulnerability);
                }
            }
        }

        return detected;
    }

    private boolean isVulnerable(TaintSink sink, TaintVariable variable) {
        // 简单的漏洞检测逻辑
        switch (sink.getType()) {
            case SQL_EXECUTION:
                return variable.isTainted() && (variable.getType().equals("String") || variable.getType().equals("Object"));
            case COMMAND_EXECUTION:
                return variable.isTainted() && variable.getType().equals("String");
            case FILE_OPERATION:
                return variable.isTainted() && variable.getType().equals("String");
            case NETWORK_REQUEST:
                return variable.isTainted();
            case DESERIALIZATION:
                return variable.isTainted();
            case LOGGING:
                return variable.isTainted() && variable.getType().equals("String");
            case REFLECTION:
                return variable.isTainted();
            default:
                return variable.isTainted();
        }
    }

    private String getVulnerabilityType(TaintSink sink) {
        switch (sink.getType()) {
            case SQL_EXECUTION:
                return "SQL_INJECTION";
            case COMMAND_EXECUTION:
                return "COMMAND_INJECTION";
            case FILE_OPERATION:
                return "PATH_TRAVERSAL";
            case NETWORK_REQUEST:
                return "SSRF";
            case DESERIALIZATION:
                return "INSECURE_DESERIALIZATION";
            case LOGGING:
                return "INFORMATION_DISCLOSURE";
            case REFLECTION:
                return "CODE_INJECTION";
            default:
                return "SECURITY_VULNERABILITY";
        }
    }

    private String getVulnerabilityDescription(TaintSink sink, TaintVariable variable) {
        return String.format("Potential %s vulnerability: tainted variable '%s' used in %s operation",
                getVulnerabilityType(sink), variable.getName(), sink.getType().name());
    }

    private String getRecommendation(TaintSink sink) {
        switch (sink.getType()) {
            case SQL_EXECUTION:
                return "Use parameterized queries or prepared statements";
            case COMMAND_EXECUTION:
                return "Avoid executing commands with user input, use whitelisting if necessary";
            case FILE_OPERATION:
                return "Validate and sanitize file paths, use whitelisting";
            case NETWORK_REQUEST:
                return "Validate and sanitize URLs, use whitelisting";
            case DESERIALIZATION:
                return "Use safe deserialization libraries, validate input";
            case LOGGING:
                return "Sanitize user input before logging";
            case REFLECTION:
                return "Avoid using reflection with user input, use whitelisting";
            default:
                return "Validate and sanitize user input before use";
        }
    }

    private String getImpact(TaintSink sink) {
        switch (sink.getSeverity()) {
            case HIGH:
                return "Potential system compromise, data breach, or service disruption";
            case MEDIUM:
                return "Potential data leakage, privilege escalation, or service degradation";
            case LOW:
                return "Potential information disclosure or minor service issues";
            default:
                return "Potential security impact";
        }
    }

    @Override
    public Set<TaintVariable> getTaintedVariables() {
        Set<TaintVariable> tainted = new HashSet<>();
        for (TaintVariable variable : variables) {
            if (variable.isTainted()) {
                tainted.add(variable);
            }
        }
        return tainted;
    }

    @Override
    public List<TaintPath> getTaintPaths(TaintVariable variable) {
        return variable.getPath() != null ? variable.getPath() : new ArrayList<>();
    }

    @Override
    public void reset() {
        sources.clear();
        variables.clear();
        vulnerabilities.clear();
        pathMap.clear();
        log.info("Taint tracker reset");
    }

    /**
     * 分析项目的污点追踪
     * @param projectId 项目ID
     * @param entryPoint 入口点（可选）
     * @return 检测到的漏洞列表
     */
    public List<TaintVulnerability> analyzeProject(Long projectId, String entryPoint) {
        initialize();
        
        // 这里应该实现完整的项目分析逻辑
        // 1. 加载项目的方法调用图
        // 2. 识别污点来源
        // 3. 追踪污点传播
        // 4. 检测漏洞
        
        log.info("Analyzing project {} with entry point {}", projectId, entryPoint);
        
        // 模拟分析结果
        // 实际实现时应该从Neo4j加载数据并进行分析
        
        // 模拟HTTP参数作为污点来源
        TaintSource httpSource = TaintSource.builder()
                .type(TaintSource.SourceType.HTTP_PARAMETER)
                .name("HTTP Request Parameter")
                .description("User input from HTTP request")
                .location(CodeLocation.builder()
                        .line(1)
                        .column(0)
                        .build())
                .build();
        sources.add(httpSource);
        
        // 模拟SQL注入漏洞
        TaintSink sqlSink = TaintSink.builder()
                .type(TaintSink.SinkType.SQL_EXECUTION)
                .name("SQL Execution")
                .description("Database query execution")
                .severity(TaintSink.Severity.HIGH)
                .location(CodeLocation.builder()
                        .line(10)
                        .column(0)
                        .build())
                .build();
        
        // 模拟污点变量
        TaintVariable taintedVar = TaintVariable.builder()
                .name("userInput")
                .type("String")
                .tainted(true)
                .source(httpSource)
                .location(CodeLocation.builder()
                        .line(5)
                        .column(0)
                        .build())
                .scope(TaintVariable.Scope.LOCAL)
                .build();
        variables.add(taintedVar);
        
        // 检测漏洞
        List<TaintVulnerability> detectedVulns = detectVulnerabilities(sqlSink, Arrays.asList(taintedVar));
        
        log.info("Project analysis completed. Found {} vulnerabilities", detectedVulns.size());
        
        return detectedVulns;
    }

    /**
     * 获取项目的污点来源
     * @param projectId 项目ID
     * @return 污点来源列表
     */
    public List<TaintSource> getTaintSources(Long projectId) {
        log.info("Getting taint sources for project {}", projectId);
        return new ArrayList<>(sources);
    }

    /**
     * 获取指定漏洞的传播路径
     * @param vulnerabilityId 漏洞ID
     * @return 污点传播路径
     */
    public TaintPath getTaintPath(String vulnerabilityId) {
        log.info("Getting taint path for vulnerability {}", vulnerabilityId);
        
        // 查找对应漏洞的路径
        for (TaintVulnerability vuln : vulnerabilities) {
            if (vuln.getId().equals(vulnerabilityId) && !vuln.getPaths().isEmpty()) {
                return vuln.getPaths().get(0);
            }
        }
        
        // 返回空路径
        return TaintPath.builder()
                .id(vulnerabilityId)
                .startLocation(null)
                .endLocation(null)
                .steps(new ArrayList<>())
                .length(0)
                .build();
    }

    /**
     * 清除分析结果
     * @param projectId 项目ID
     */
    public void clearAnalysisResults(Long projectId) {
        log.info("Clearing analysis results for project {}", projectId);
        reset();
    }
}
