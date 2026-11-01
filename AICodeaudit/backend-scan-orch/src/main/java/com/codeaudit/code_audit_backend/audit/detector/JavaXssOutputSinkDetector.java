package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java XSS 输出面检测器：污点数据写入 HTTP/HTML 输出 API（直接拼接待输出文本）。
 *
 * <p>行级口径补位（多语言框架基准实证）：Vert.x {@code ctx.response().end("<div>"+input)}、
 * Servlet {@code response.getWriter().print(...)}、{@code PrintWriter.print(...)} 形态
 * 此前无制品级行检测覆盖（auditCodeInternal 的逐行 XSS 规则不进入制品扫描路径）。</p>
 *
 * <p>防误报约束：输出参数须含污点源（请求取参/绑定注解/框架表单 getter）且拼接非常量，
 * 出现 HTML 转义（escapeHtml/htmlEscape/encodeForHTML 等）视为已消毒。</p>
 */
public class JavaXssOutputSinkDetector implements SecurityIssueDetector {

    private static final String TYPE = "XSS";
    private static final String RULE = "java-xss-output";

    /** 输出面 sink：HTTP 响应 end / getWriter 输出 / 常见 writer 变量输出。 */
    private static final Pattern OUTPUT_SINK_PATTERN = Pattern.compile(
            "(?i)\\bresponse\\s*\\(\\s*\\)\\s*\\.\\s*end\\s*\\("
                    + "|getWriter\\s*\\(\\s*\\)\\s*\\.\\s*(?:append|print|println|write)\\s*\\("
                    + "|\\b(?:out|writer|pw|printWriter|outputWriter)\\s*\\.\\s*(?:append|print|println|write)\\s*\\("
    );

    /** 请求取参源（对齐 SqlInjectionDetector/JavaDangerousApiDetector 的 J04-1 集合）。 */
    private static final Pattern REQUEST_SOURCE_PATTERN = Pattern.compile(
            "(?i)\\b(?:request|req)\\s*\\.\\s*(?:getParameter|getParameterValues|getParameterMap|getHeader|getCookies|getInputStream|getReader)\\s*\\("
                    + "|\\bgetPara(?:Map|Values|ToInt|ToLong|ToBoolean)?\\s*\\("
                    + "|\\.\\s*getParam\\s*\\("
                    + "|\\.\\s*getFormAttribute\\s*\\("
                    + "|\\.\\s*getQueryParam\\s*\\("
                    + "|ctx\\s*\\.\\s*(?:request|query|params)\\b"
    );

    private static final Pattern ANNOTATED_BINDING_PATTERN = Pattern.compile(
            "(?i)@(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody"
                    + "|ModelAttribute|QueryParam|FormParam|PathParam|HeaderParam|BeanParam|Param)\\b"
    );

    /** HTML 转义消毒器。 */
    private static final Pattern SANITIZER_PATTERN = Pattern.compile(
            "(?i)(?:escapeHtml|htmlEscape|escapeXml|escapeJavaScript|escapeCss|encodeForHTML|encodeForJavaScript"
                    + "|OWASP\\.Encoder|StringEscapeUtils|JsonStringEncoder|JavaScriptUtils|sanitize)"
    );

    /** 框架表单绑定类：POJO getter 即远端输入。 */
    private static final Pattern FORM_BINDING_CLASS_PATTERN = Pattern.compile(
            "extends\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:ActionSupport|SimpleFormController|BaseController)\\b"
    );
    private static final Pattern FORM_BINDING_GETTER_PATTERN = Pattern.compile(
            "(?:(?:[A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*)?get(?!Connection|Session|Context|DataSource|Logger|Writer"
                    + "|Reader|Service|Factory|Manager|Mapper|Repository|Bean|Class|Time|Date"
                    + "|Resource|Environment|Properties|Init|Parent|Component|Adapter|Handler|Channel|Socket"
                    + "|Stream|Entity|Model|Meta|Object|Local|Remote)[A-Z]\\w*\\s*\\(\\s*\\)"
    );

    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile(
            "\"(?:\\\\.|[^\\\\\"])*\"|'(?:\\\\.|[^\\\\'])*'"
    );
    private static final Pattern IDENTIFIER_PATTERN = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*");

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        if (code == null || code.trim().isEmpty() || !isJava(language, filePath)) {
            return Collections.emptyList();
        }
        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        Set<String> fingerprints = new HashSet<String>();
        boolean formBindingClass = FORM_BINDING_CLASS_PATTERN.matcher(code).find();

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> taintedVariables = new HashSet<String>();
        String currentMethod = "";
        for (int i = 0; i < lines.length; i++) {
            String line = stripComment(lines[i]);
            if (line.trim().isEmpty()) {
                continue;
            }
            collectTaintedAssignments(line, taintedVariables, formBindingClass);
            Matcher sink = OUTPUT_SINK_PATTERN.matcher(line);
            if (sink.find()) {
                String arguments = argumentsAfter(line, sink.end());
                if (isTaintedOutput(arguments, taintedVariables, formBindingClass)
                        && !SANITIZER_PATTERN.matcher(line).find()) {
                    addFinding(findings, fingerprints, filePath, i + 1, currentMethod,
                            arguments);
                }
            }
            currentMethod = methodName(currentMethod, line);
        }
        return findings;
    }

    private void collectTaintedAssignments(String line, Set<String> taintedVariables, boolean formBindingClass) {
        Matcher assignment = Pattern.compile(
                "(?:\\bfinal\\s+)?(?:[A-Za-z_$][A-Za-z0-9_$.<>\\[\\],?]*\\s+)?"
                        + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*(.+?);?\\s*$").matcher(line);
        while (assignment.find()) {
            String variable = assignment.group(1);
            String expression = assignment.group(2);
            if (REQUEST_SOURCE_PATTERN.matcher(expression).find()
                    || (formBindingClass && FORM_BINDING_GETTER_PATTERN.matcher(expression).find())
                    || containsTaintedIdentifier(expression, taintedVariables)) {
                taintedVariables.add(variable);
            } else {
                taintedVariables.remove(variable);
            }
        }
    }

    private boolean isTaintedOutput(String arguments, Set<String> taintedVariables, boolean formBindingClass) {
        if (arguments == null || arguments.trim().isEmpty()) {
            return false;
        }
        if (REQUEST_SOURCE_PATTERN.matcher(arguments).find()
                || (formBindingClass && FORM_BINDING_GETTER_PATTERN.matcher(arguments).find())) {
            return true;
        }
        // 污点变量参与拼接（字面量外出现污点标识符）
        return containsTaintedIdentifier(arguments, taintedVariables);
    }

    private boolean containsTaintedIdentifier(String text, Set<String> taintedVariables) {
        if (taintedVariables.isEmpty()) {
            return false;
        }
        String literalFree = STRING_LITERAL_PATTERN.matcher(text).replaceAll("");
        Matcher identifier = IDENTIFIER_PATTERN.matcher(literalFree);
        while (identifier.find()) {
            if (taintedVariables.contains(identifier.group())) {
                return true;
            }
        }
        return false;
    }

    private String argumentsAfter(String line, int fromIndex) {
        int open = line.indexOf('(', fromIndex - 1);
        if (open < 0) {
            return line.substring(Math.min(fromIndex, line.length()));
        }
        int depth = 0;
        for (int i = open; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return line.substring(open + 1, i);
                }
            }
        }
        return line.substring(open + 1);
    }

    private String methodName(String current, String line) {
        Matcher method = Pattern.compile(
                "(?:public|protected|private)?\\s*(?:static\\s+)?[\\w$\\[\\]<>,.]++\\s+"
                        + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\([^)]*\\)\\s*(?:throws[^{]+)?\\{").matcher(line);
        return method.find() ? method.group(1) : current;
    }

    private String stripComment(String line) {
        int index = line.indexOf("//");
        return index >= 0 ? line.substring(0, index) : line;
    }

    private boolean isJava(String language, String filePath) {
        String normalized = language == null ? "" : language.trim().toLowerCase();
        if ("java".equals(normalized) || "jsp".equals(normalized)) {
            return true;
        }
        return filePath != null && filePath.toLowerCase().endsWith(".java");
    }

    private void addFinding(List<VulnerabilityDTO> findings, Set<String> fingerprints,
                            String filePath, int lineNumber, String methodName, String arguments) {
        String fingerprint = TYPE + "|" + (filePath != null ? filePath : "") + "|" + lineNumber;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO finding = new VulnerabilityDTO();
        finding.setType(TYPE);
        finding.setSeverity("high");
        finding.setDescription("可能的跨站脚本漏洞：用户可控数据直接拼接到 HTTP/HTML 输出 API。");
        finding.setRecommendation("输出前使用 HTML 转义（如 HtmlUtils.htmlEscape / OWASP Encoder），或使用模板引擎自动转义。");
        finding.setStatus("open");
        finding.setDetectedTime(LocalDateTime.now());
        finding.setFile(filePath);
        finding.setLine(String.valueOf(lineNumber));
        finding.setMethodName(methodName);
        finding.setSlink(RULE);
        findings.add(finding);
    }
}
