package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight, scope-aware SQL injection detector used by the default engine.
 *
 * <p>The detector intentionally remains parser-independent so artifact scans can
 * handle incomplete source files. It analyzes logical statements rather than
 * physical lines and requires a user-controlled value to reach dynamic SQL or
 * a database execution API.</p>
 */
public class SqlInjectionDetector implements SecurityIssueDetector {
    private static final String TYPE = "SQL_INJECTION";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的SQL注入漏洞：用户可控数据经污点传播参与SQL拼接或动态查询执行";
    private static final String RECOMMENDATION = "使用参数化查询、预编译语句或安全的ORM绑定参数；表名、列名和排序方向使用固定白名单映射。";

    private static final Pattern REQUEST_SOURCE_PATTERN = Pattern.compile(
            "(?i)("
                    + "request\\s*\\.\\s*(getParameter|getParameterValues|getParameterMap|getHeader|getCookies|getInputStream)\\s*\\("
                    + "|request\\s*\\.\\s*(args|form|json|values|cookies|GET|POST|body)\\b"
                    + "|request\\s*\\.\\s*(get_json|query_params)\\s*\\("
                    + "|serverRequest\\s*\\.\\s*(queryParam|pathVariable|headers|cookies|bodyToMono)\\s*\\("
                    + "|req(?:uest)?\\s*\\.\\s*(query|body|params|headers|cookies)\\b"
                    + "|ctx\\s*\\.\\s*(query|request|params|headers|cookies)\\b"
                    + "|(?:request|req|ctx|event)\\s*\\[[^\\]]+\\]"
                    + "|\\$_(GET|POST|REQUEST|COOKIE|FILES)\\b"
                    + "|\\b(input|raw_input)\\s*\\("
                    + "|flask\\s*\\.\\s*request\\b"
                    + "|self\\s*\\.\\s*get_argument\\s*\\("
                    + "|\\b(searchParams|urlSearchParams)\\s*\\.\\s*get\\s*\\("
                    // J04-1 对齐：JFinal getPara 系（无接收者）与任意接收者 getParam/getFormAttribute
                    + "|\\bgetPara(?:Map|Values|ToInt|ToLong|ToBoolean)?\\s*\\("
                    + "|\\.\\s*getParam\\s*\\("
                    + "|\\.\\s*getFormAttribute\\s*\\("
                    + ")"
    );

    /** Solon @Param 绑定注解（org.noear.solon 文件内启用；与 MyBatis @Param 同名须 FQN 防护）。 */
    private static final Pattern ANNOTATED_SOLON_PARAM_PATTERN = Pattern.compile(
            "(?i)@(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|RequestPart|ModelAttribute"
                    + "|QueryParam|FormParam|PathParam|HeaderParam|BeanParam|Param)\\b"
                    + "(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?"
                    + "((?:[A-Za-z_$][A-Za-z0-9_$.<>\\[\\],?]*\\s+)+)"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)"
    );
    /** 框架表单绑定类（Struts ActionSupport / Spring XML SimpleFormController）：POJO getter 即远端输入。 */
    private static final Pattern FORM_BINDING_CLASS_PATTERN = Pattern.compile(
            "extends\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:ActionSupport|SimpleFormController)\\b"
    );
    /** 表单绑定 getter 调用（getKeyword() / form.getKeyword()）；技术 getter 黑名单防 getConnection 等误染。 */
    private static final Pattern FORM_BINDING_GETTER_PATTERN = Pattern.compile(
            "(?:(?:[A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*)?get(?!Connection|Session|Context|DataSource|Logger|Writer|Reader"
                    + "|Service|Factory|Manager|Mapper|Repository|Bean|Class|Time|Date|Resource"
                    + "|Environment|Properties|Init|Parent|Component|Adapter|Handler|Channel|Socket|Stream"
                    + "|Entity|Model|Meta|Object|Local|Remote)[A-Z]\\w*\\s*\\(\\s*\\)"
    );
    private static final Pattern ANNOTATED_REQUEST_PARAMETER_PATTERN = Pattern.compile(
            "(?i)@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|RequestPart|ModelAttribute"
                    + "|QueryParam|FormParam|PathParam|HeaderParam|BeanParam)\\b"
                    + "(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?"
                    + "((?:[A-Za-z_$][A-Za-z0-9_$.<>\\[\\],?]*\\s+)+)"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)"
    );
    private static final Pattern WEB_HANDLER_PATTERN = Pattern.compile(
            "(?i)(@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|GET|POST|PUT|DELETE|PATCH|Path)\\b"
                    + "|@(app|router|blueprint|bp)\\s*\\.\\s*(get|post|put|delete|patch|route)\\s*\\()"
    );
    private static final Pattern SQL_KEYWORD_PATTERN = Pattern.compile(
            "(?is)\\b("
                    + "select\\b[\\s\\S]*?\\bfrom"
                    + "|insert\\s+into"
                    + "|update\\b[\\s\\S]*?\\bset"
                    + "|delete\\s+from"
                    + "|merge\\s+into"
                    + "|replace\\s+into"
                    + "|(drop|create|alter|truncate)\\s+table"
                    + "|with\\b[\\s\\S]*?\\b(select|insert|update|delete)\\b"
                    + "|call\\b"
                    + ")"
    );
    private static final Pattern DYNAMIC_SQL_PATTERN = Pattern.compile(
            "(?is)(\\+|\\$\\{|\\.format\\s*\\(|\\.formatted\\s*\\(|String\\s*\\.\\s*format\\s*\\("
                    + "|MessageFormat\\s*\\.\\s*format\\s*\\(|\\.concat\\s*\\("
                    + "|StringBuilder|StringBuffer|\\.append\\s*\\(|\\bjoin\\s*\\(|\\.replace\\s*\\("
                    + "|\\s%\\s*(?:\\(|[A-Za-z_$])|(?:^|[=(,]\\s*)[fF][\\\"'])"
    );
    private static final Pattern EXPLICIT_EXECUTION_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(?:db|database|jdbcTemplate|namedParameterJdbcTemplate|jdbcClient|entityManager|em|session|cursor"
                    + "|conn|connection|statement|stmt|ps|preparedStatement|sequelize|knex|dsl|jooq|dslContext|handle|jdbi"
                    + "|sqlClient|databaseClient|r2dbcEntityTemplate|[A-Za-z_$][A-Za-z0-9_$]*(?:Jdbc|JdbcTemplate))"
                    + "\\s*(?:\\.|->)\\s*(?:createQuery|createNativeQuery|createSQLQuery|createMutationQuery|createSelectionQuery"
                    + "|createUpdate|executeQuery|executeUpdate|executeLargeUpdate|queryForObject|queryForList"
                    + "|queryForMap|queryForRowSet|batchUpdate|addBatch|prepareStatement|prepareCall"
                    + "|rawQuery|execSQL|findBySql|executeSql|exec_driver_sql|executemany|executescript"
                    + "|namedQuery)\\s*\\("
    );
    private static final Pattern QUALIFIED_DATABASE_SINK_PATTERN = Pattern.compile(
            "(?i)\\b(?:"
                    + "db|database|jdbcTemplate|namedParameterJdbcTemplate|jdbcClient|entityManager|em|session|cursor"
                    + "|conn|connection|statement|stmt|ps|preparedStatement|sequelize|knex|dsl|jooq|dslContext|handle|jdbi"
                    + "|sqlClient|databaseClient"
                    + "|r2dbcEntityTemplate"
                    + "|[A-Za-z_$][A-Za-z0-9_$]*(?:Jdbc|JdbcTemplate)"
                    + ")\\s*(?:\\.|->)\\s*(query|update|execute|executeLargeUpdate|run|select|statement"
                    + "|raw|sql|fetch|resultQuery|createQuery|createUpdate|createMutationQuery"
                    + "|createSelectionQuery|addBatch|prepareStatement|prepareCall|exec_driver_sql)\\s*\\("
    );
    private static final Pattern UNSAFE_RAW_SQL_SINK_PATTERN = Pattern.compile(
            "(?i)(?:\\.|->)\\s*\\$(?:queryRawUnsafe|executeRawUnsafe)\\s*\\("
    );
    private static final Pattern ASSIGNMENT_PATTERN = Pattern.compile(
            "(?is)(?:\\b(?:final|const|let|var)\\s+)?"
                    + "(?:[A-Za-z_$][A-Za-z0-9_$.<>\\[\\],?]*\\s+)?"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*(=|:=|\\+=)\\s*(?![=>])(.+)"
    );
    private static final Pattern APPEND_RECEIVER_PATTERN = Pattern.compile(
            "(?i)\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*append\\s*\\("
    );
    private static final Pattern JAVA_METHOD_PATTERN = Pattern.compile(
            "(?:public|protected|private)?\\s*(?:static\\s+)?(?:final\\s+)?(?:synchronized\\s+)?"
                    + "[\\w$\\[\\]<>,.]++\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)"
                    + "\\s*(?:throws[^{]+)?\\{"
    );
    private static final Pattern JAVASCRIPT_FUNCTION_PATTERN = Pattern.compile(
            "(?:async\\s+)?function\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\([^)]*\\)\\s*\\{"
    );
    private static final Pattern JAVASCRIPT_ARROW_PATTERN = Pattern.compile(
            "(?:(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*)?"
                    + "(?:async\\s*)?\\([^)]*\\)\\s*=>\\s*\\{"
    );
    private static final Pattern PYTHON_FUNCTION_PATTERN = Pattern.compile(
            "(?m)^(?:[ \\t]*)(?:async\\s+)?def\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*\\(([^)]*)\\)\\s*:"
    );
    private static final Pattern STRONG_NUMERIC_SANITIZER_PATTERN = Pattern.compile(
            "(?i)^\\s*(?:Integer\\.parseInt|Long\\.parseLong|Short\\.parseShort|Byte\\.parseByte"
                    + "|Float\\.parseFloat|Double\\.parseDouble|Integer\\.valueOf|Long\\.valueOf"
                    + "|Short\\.valueOf|Byte\\.valueOf|Float\\.valueOf|Double\\.valueOf"
                    + "|Boolean\\.parseBoolean|Boolean\\.valueOf|int|long|short|byte|float|double|boolean)\\s*\\("
    );
    private static final String STRING_LITERAL_REGEX =
            "(?:\\\"(?:\\\\.|[^\\\\\\\"])*\\\"|'(?:\\\\.|[^\\\\'])*')";
    private static final Pattern FIXED_LITERAL_CHOICE_PATTERN = Pattern.compile(
            "(?s)^.*\\?\\s*" + STRING_LITERAL_REGEX + "\\s*:\\s*"
                    + STRING_LITERAL_REGEX + "\\s*;?\\s*$"
    );
    private static final Pattern DESTRUCTURING_ASSIGNMENT_PATTERN = Pattern.compile(
            "(?s)(?:const|let|var)\\s*\\{([^}]+)}\\s*=\\s*(.+)"
    );
    private static final Pattern IDENTIFIER_PATTERN = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*");

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        if (code == null || code.trim().isEmpty() || !supports(language, filePath)) {
            return Collections.emptyList();
        }

        String normalizedLanguage = normalizeLanguage(language, filePath);
        String[] originalLines = code.split("\\r?\\n", -1);
        String[] codeLines = stripComments(originalLines, normalizedLanguage);
        List<LogicalStatement> statements = buildLogicalStatements(codeLines, normalizedLanguage);
        assignScopes(statements, normalizedLanguage);
        // 文件级源上下文：Solon @Param 绑定 / 框架表单绑定类（Struts、Spring XML）
        boolean solonFile = code.contains("org.noear.solon");
        boolean formBindingClass = FORM_BINDING_CLASS_PATTERN.matcher(code).find();

        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        Set<String> fingerprints = new HashSet<String>();
        Map<String, FlowState> states = initializeFlowStates(statements, solonFile);

        for (LogicalStatement statement : statements) {
            FlowState state = getOrCreateFlowState(states, statement.scopeId);
            if (isExecutionSink(statement.text)) {
                String firstArgument = extractFirstSinkArgument(statement.text);
                if (firstArgument != null && !firstArgument.trim().isEmpty()) {
                    UnsafeSqlValue executed = findReferencedUnsafeValue(firstArgument, state.unsafeSqlValues);
                    if (executed != null) {
                        addFinding(findings, fingerprints, filePath,
                                executed.evidenceLine, executed.methodName, "污点动态SQL进入数据库执行API");
                    } else if ((isTaintedExpression(firstArgument, state.taintedVariables)
                            || (formBindingClass && FORM_BINDING_GETTER_PATTERN.matcher(
                                    textWithInterpolationExpressions(firstArgument)).find()))
                            && (isPotentialRawSqlArgument(firstArgument)
                            || containsAnyIdentifier(textWithInterpolationExpressions(firstArgument), state.sqlCandidates))) {
                        addFinding(findings, fingerprints, filePath,
                                statement.startLine, statement.methodName, "用户可控SQL直接进入数据库执行API");
                    }
                }
            }
            updateFlowState(statement, state, formBindingClass);
        }
        return findings;
    }

    private Map<String, FlowState> initializeFlowStates(List<LogicalStatement> statements, boolean solonFile) {
        Map<String, FlowState> states = new HashMap<String, FlowState>();
        for (LogicalStatement statement : statements) {
            FlowState state = getOrCreateFlowState(states, statement.scopeId);
            state.taintedVariables.addAll(extractAnnotatedRequestVariables(statement.text));
            if (solonFile) {
                state.taintedVariables.addAll(extractAnnotatedVariables(statement.text, ANNOTATED_SOLON_PARAM_PATTERN));
            }
            String semanticText = textWithInterpolationExpressions(statement.text);
            if (WEB_HANDLER_PATTERN.matcher(semanticText).find()) {
                state.taintedVariables.addAll(extractHandlerParameters(statement.text));
            }
        }
        return states;
    }

    private void updateFlowState(LogicalStatement statement, FlowState state, boolean formBindingClass) {
        Assignment assignment = parseAssignment(statement.text);
        if (assignment != null) {
            boolean additive = "+=".equals(assignment.operator);
            boolean sourceReach = REQUEST_SOURCE_PATTERN.matcher(
                    textWithInterpolationExpressions(assignment.expression)).find()
                    || (formBindingClass && FORM_BINDING_GETTER_PATTERN.matcher(
                            textWithInterpolationExpressions(assignment.expression)).find());
            boolean taintedReach = containsAnyIdentifier(
                    textWithInterpolationExpressions(assignment.expression), state.taintedVariables);
            boolean referencesCandidate = containsAnyIdentifier(
                    textWithInterpolationExpressions(assignment.expression), state.sqlCandidates);
            UnsafeSqlValue propagated = additive
                    ? state.unsafeSqlValues.get(assignment.variableName)
                    : findReferencedUnsafeValue(assignment.expression, state.unsafeSqlValues);

            if (!additive) {
                state.taintedVariables.remove(assignment.variableName);
                state.sqlCandidates.remove(assignment.variableName);
                state.unsafeSqlValues.remove(assignment.variableName);
            }

            if (!isStrongSanitizerAssignment(statement.text)
                    && (sourceReach || taintedReach || (additive && state.taintedVariables.contains(assignment.variableName)))) {
                state.taintedVariables.add(assignment.variableName);
            }

            if (hasSqlIntent(statement.text) || referencesCandidate
                    || (additive && state.sqlCandidates.contains(assignment.variableName))) {
                state.sqlCandidates.add(assignment.variableName);
            }

            if (propagated != null) {
                state.unsafeSqlValues.put(assignment.variableName, new UnsafeSqlValue(
                        propagated.evidenceLine, statement.methodName, propagated.reason));
            } else if (isDynamicTaintedSql(
                    statement.text, assignment.expression, assignment.variableName,
                    state.sqlCandidates, state.taintedVariables)) {
                state.unsafeSqlValues.put(assignment.variableName, new UnsafeSqlValue(
                        statement.startLine, statement.methodName, "污点数据参与动态SQL构造"));
            }
        }

        state.taintedVariables.addAll(extractDestructuredVariables(statement.text));
        Matcher appendMatcher = APPEND_RECEIVER_PATTERN.matcher(statement.text);
        while (appendMatcher.find()) {
            String receiver = appendMatcher.group(1);
            String appendedExpression = statement.text.substring(appendMatcher.end());
            if (isTaintedExpression(appendedExpression, state.taintedVariables)) {
                state.taintedVariables.add(receiver);
                if (state.sqlCandidates.contains(receiver)) {
                    state.unsafeSqlValues.put(receiver, new UnsafeSqlValue(
                            statement.startLine, statement.methodName,
                            "污点数据追加到动态SQL构造器"));
                }
            }
        }
    }

    private boolean isDynamicTaintedSql(String statement,
                                        String expression,
                                        String target,
                                        Set<String> sqlCandidates,
                                        Set<String> taintedVariables) {
        if (!hasDynamicSqlConstruction(statement) || !isTaintedExpression(expression, taintedVariables)) {
            return false;
        }
        return hasSqlIntent(statement) || sqlCandidates.contains(target);
    }

    private boolean hasSqlIntent(String text) {
        return SQL_KEYWORD_PATTERN.matcher(text != null ? text : "").find();
    }

    private boolean hasDynamicSqlConstruction(String text) {
        return DYNAMIC_SQL_PATTERN.matcher(text != null ? text : "").find();
    }

    private boolean isTaintedExpression(String expression, Set<String> taintedVariables) {
        if (expression == null) {
            return false;
        }
        String expressionText = textWithInterpolationExpressions(expression);
        return REQUEST_SOURCE_PATTERN.matcher(expressionText).find()
                || containsAnyIdentifier(expressionText, taintedVariables);
    }

    private boolean isExecutionSink(String statement) {
        return EXPLICIT_EXECUTION_SINK_PATTERN.matcher(statement).find()
                || QUALIFIED_DATABASE_SINK_PATTERN.matcher(statement).find()
                || UNSAFE_RAW_SQL_SINK_PATTERN.matcher(statement).find();
    }

    private boolean isPotentialRawSqlArgument(String firstArgument) {
        return hasSqlIntent(firstArgument) || hasDynamicSqlConstruction(firstArgument);
    }

    private String extractFirstSinkArgument(String statement) {
        int openParenthesis = sinkOpeningParenthesis(statement);
        if (openParenthesis < 0) {
            return null;
        }
        StringBuilder argument = new StringBuilder();
        int nestedParentheses = 0;
        int nestedBrackets = 0;
        int nestedBraces = 0;
        char quote = 0;
        boolean escaped = false;
        for (int i = openParenthesis + 1; i < statement.length(); i++) {
            char current = statement.charAt(i);
            if (quote != 0) {
                argument.append(current);
                if (escaped) {
                    escaped = false;
                } else if (current == '\\') {
                    escaped = true;
                } else if (current == quote) {
                    quote = 0;
                }
                continue;
            }
            if (current == '\'' || current == '"' || current == '`') {
                quote = current;
                argument.append(current);
            } else if (current == '(') {
                nestedParentheses++;
                argument.append(current);
            } else if (current == ')') {
                if (nestedParentheses == 0 && nestedBrackets == 0 && nestedBraces == 0) {
                    break;
                }
                nestedParentheses--;
                argument.append(current);
            } else if (current == '[') {
                nestedBrackets++;
                argument.append(current);
            } else if (current == ']') {
                nestedBrackets--;
                argument.append(current);
            } else if (current == '{') {
                nestedBraces++;
                argument.append(current);
            } else if (current == '}') {
                nestedBraces--;
                argument.append(current);
            } else if (current == ',' && nestedParentheses == 0 && nestedBrackets == 0 && nestedBraces == 0) {
                break;
            } else {
                argument.append(current);
            }
        }
        return argument.toString().trim();
    }

    private int sinkOpeningParenthesis(String statement) {
        Matcher unsafeRaw = UNSAFE_RAW_SQL_SINK_PATTERN.matcher(statement);
        if (unsafeRaw.find()) {
            return unsafeRaw.end() - 1;
        }
        Matcher explicit = EXPLICIT_EXECUTION_SINK_PATTERN.matcher(statement);
        if (explicit.find()) {
            return explicit.end() - 1;
        }
        Matcher qualified = QUALIFIED_DATABASE_SINK_PATTERN.matcher(statement);
        return qualified.find() ? qualified.end() - 1 : -1;
    }

    private UnsafeSqlValue findReferencedUnsafeValue(String expression, Map<String, UnsafeSqlValue> unsafeValues) {
        if (unsafeValues == null || unsafeValues.isEmpty()) {
            return null;
        }
        String identifiers = textWithInterpolationExpressions(expression);
        for (Map.Entry<String, UnsafeSqlValue> entry : unsafeValues.entrySet()) {
            if (containsIdentifier(identifiers, entry.getKey())) {
                return entry.getValue();
            }
        }
        return null;
    }

    private Assignment parseAssignment(String statement) {
        // Match assignment syntax outside string literals. The replacement keeps
        // interpolation expressions, so f-strings and template strings still flow.
        Matcher matcher = ASSIGNMENT_PATTERN.matcher(textWithInterpolationExpressions(statement));
        if (!matcher.find()) {
            return null;
        }
        return new Assignment(matcher.group(1), matcher.group(2), statement.substring(matcher.start(3)));
    }

    private Set<String> extractDestructuredVariables(String statement) {
        Matcher matcher = DESTRUCTURING_ASSIGNMENT_PATTERN.matcher(statement);
        if (!matcher.find() || !REQUEST_SOURCE_PATTERN.matcher(
                textWithInterpolationExpressions(matcher.group(2))).find()) {
            return Collections.emptySet();
        }
        Set<String> variables = new HashSet<String>();
        for (String entry : matcher.group(1).split(",")) {
            String candidate = entry.trim();
            int colon = candidate.lastIndexOf(':');
            if (colon >= 0) {
                candidate = candidate.substring(colon + 1).trim();
            }
            int equals = candidate.indexOf('=');
            if (equals >= 0) {
                candidate = candidate.substring(0, equals).trim();
            }
            if (IDENTIFIER_PATTERN.matcher(candidate).matches()) {
                variables.add(candidate);
            }
        }
        return variables;
    }

    private Set<String> extractAnnotatedRequestVariables(String statement) {
        return extractAnnotatedVariables(statement, ANNOTATED_REQUEST_PARAMETER_PATTERN);
    }

    private Set<String> extractAnnotatedVariables(String statement, Pattern pattern) {
        Set<String> variables = new HashSet<String>();
        String semanticText = textWithInterpolationExpressions(statement);
        Matcher matcher = pattern.matcher(semanticText);
        while (matcher.find()) {
            // type 组字符类含逗号（泛型用），会贪婪吞过参数分隔符（@QueryParam(...) String name, Connection c
            // → group(3) 误取 connection）。剥泛型后若仍含逗号，按最后一段重解析真实绑定变量，
            // 且豁免判定的类型同样取 head 段去掉尾部变量名——否则 "Integer id, Statement " 整段
            // 参与判型，数值绑定豁免在多参数形态下永远失效（2026-11-05 排查：该形态自 3be3ec04
            // 逗号修正起持续误报）。
            String typeText = matcher.group(2);
            String variableName = matcher.group(3);
            int comma = firstCommaOutsideGenerics(typeText);
            if (comma >= 0) {
                String head = typeText.substring(0, comma).trim();
                String name = lastIdentifierOf(head);
                if (name != null && !name.isEmpty()) {
                    variableName = name;
                    String headType = head.substring(0, head.length() - name.length()).trim();
                    if (!headType.isEmpty()) {
                        typeText = headType;
                    }
                }
            }
            if (!isSqlSafeBoundType(typeText)
                    && !hasSqlSafeValidationAnnotation(parameterSlice(statement, matcher.start(), matcher.end()))) {
                variables.add(variableName);
            }
        }
        return variables;
    }

    /** 泛型外的第一个逗号位置（跨参数分隔）；无则 -1。 */
    private static int firstCommaOutsideGenerics(String text) {
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '<') {
                depth++;
            } else if (c == '>') {
                depth--;
            } else if (c == ',' && depth == 0) {
                return i;
            }
        }
        return -1;
    }

    private String lastIdentifierOf(String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        String trimmed = text.trim();
        int end = trimmed.length();
        while (end > 0 && Character.isJavaIdentifierPart(trimmed.charAt(end - 1))) {
            end--;
        }
        return end < trimmed.length() ? trimmed.substring(end) : null;
    }

    private Set<String> extractHandlerParameters(String statement) {
        String parameters = null;
        Matcher javaMatcher = JAVA_METHOD_PATTERN.matcher(statement);
        if (javaMatcher.find()) {
            parameters = javaMatcher.group(2);
        } else {
            Matcher pythonMatcher = PYTHON_FUNCTION_PATTERN.matcher(statement);
            if (pythonMatcher.find()) {
                parameters = pythonMatcher.group(2);
            }
        }
        if (parameters == null) {
            return Collections.emptySet();
        }

        Set<String> variables = new HashSet<String>();
        for (String parameter : splitTopLevel(parameters, ',')) {
            String cleaned = parameter.replaceAll("@[A-Za-z_$][A-Za-z0-9_$.]*(?:\\s*\\([^)]*\\))?", " ")
                    .replaceAll("=[\\s\\S]*$", " ")
                    .replaceAll(":\\s*[A-Za-z_$][A-Za-z0-9_$.<>\\[\\], ]*", " ")
                    .trim();
            Matcher identifierMatcher = IDENTIFIER_PATTERN.matcher(cleaned);
            String last = null;
            while (identifierMatcher.find()) {
                last = identifierMatcher.group();
            }
            if (last != null
                    && !isInfrastructureParameter(last, cleaned)
                    && !isSqlSafeBoundType(declaredType(cleaned))
                    && !hasSqlSafeValidationAnnotation(parameter)) {
                variables.add(last);
            }
        }
        return variables;
    }

    private boolean isInfrastructureParameter(String name, String declaration) {
        String lowerName = name.toLowerCase(Locale.ROOT);
        String lowerDeclaration = declaration.toLowerCase(Locale.ROOT);
        return "self".equals(lowerName)
                || "cls".equals(lowerName)
                || "request".equals(lowerName)
                || "req".equals(lowerName)
                || "response".equals(lowerName)
                || "res".equals(lowerName)
                || lowerDeclaration.contains("httpservletrequest")
                || lowerDeclaration.contains("httpservletresponse")
                || lowerDeclaration.contains("principal")
                || lowerDeclaration.contains("bindingresult")
                || lowerDeclaration.contains("model ")
                || lowerDeclaration.contains("session")
                || hasInfrastructureTypeHint(lowerDeclaration);
    }

    private boolean hasInfrastructureTypeHint(String declaration) {
        String type = declaredType(declaration);
        if (type.isEmpty()) {
            return false;
        }
        String lowerType = type.toLowerCase(Locale.ROOT);
        return lowerType.endsWith("service")
                || lowerType.endsWith("repository")
                || lowerType.endsWith("dao")
                || lowerType.endsWith("mapper")
                || lowerType.endsWith("client")
                || lowerType.endsWith("template")
                || lowerType.endsWith("factory")
                || lowerType.endsWith("validator")
                || lowerType.endsWith("converter")
                || lowerType.endsWith("executor")
                || lowerType.endsWith("datasource")
                || lowerType.endsWith("entitymanager")
                || lowerType.endsWith("connection")
                || lowerType.endsWith("statement")
                || lowerType.endsWith("session");
    }

    private boolean isSqlSafeBoundType(String type) {
        if (type == null || type.trim().isEmpty()) {
            return false;
        }
        String normalized = type.trim().toLowerCase(Locale.ROOT);
        int genericStart = normalized.indexOf('<');
        if (genericStart >= 0) {
            normalized = normalized.substring(0, genericStart);
        }
        int arrayStart = normalized.indexOf('[');
        if (arrayStart >= 0) {
            normalized = normalized.substring(0, arrayStart);
        }
        int dot = normalized.lastIndexOf('.');
        if (dot >= 0) {
            normalized = normalized.substring(dot + 1);
        }
        return "byte".equals(normalized)
                || "short".equals(normalized)
                || "int".equals(normalized)
                || "long".equals(normalized)
                || "float".equals(normalized)
                || "double".equals(normalized)
                || "boolean".equals(normalized)
                || "byte".equals(normalized)
                || "integer".equals(normalized)
                || "long".equals(normalized)
                || "float".equals(normalized)
                || "double".equals(normalized)
                || "biginteger".equals(normalized)
                || "bigdecimal".equals(normalized)
                || "uuid".equals(normalized)
                || "localdate".equals(normalized)
                || "localdatetime".equals(normalized)
                || "instant".equals(normalized);
    }

    private String declaredType(String declaration) {
        if (declaration == null || declaration.trim().isEmpty()) {
            return "";
        }
        String[] tokens = declaration.trim().split("\\s+");
        int typeIndex = 0;
        if (tokens.length > 0 && "final".equalsIgnoreCase(tokens[0])) {
            typeIndex = 1;
        }
        if (typeIndex >= tokens.length - 1) {
            return "";
        }
        return tokens[typeIndex];
    }

    private boolean isStrongSanitizerAssignment(String statement) {
        Assignment assignment = parseAssignment(statement);
        return assignment != null
                && (STRONG_NUMERIC_SANITIZER_PATTERN.matcher(assignment.expression).find()
                || isEnumValueConversion(assignment.expression)
                || FIXED_LITERAL_CHOICE_PATTERN.matcher(assignment.expression).matches());
    }

    private boolean hasSqlSafeValidationAnnotation(String declaration) {
        if (declaration == null || declaration.trim().isEmpty()) {
            return false;
        }
        String lower = declaration.toLowerCase(Locale.ROOT);
        if (lower.contains("@digits")
                || lower.contains("@min")
                || lower.contains("@max")
                || lower.contains("@positive")
                || lower.contains("@positiveorzero")
                || lower.contains("@negative")
                || lower.contains("@negativeorzero")) {
            return true;
        }
        if (!lower.contains("@pattern")) {
            return false;
        }
        String regex = extractPatternRegexp(declaration);
        return isNumericRegex(regex) || isLiteralChoiceRegex(regex);
    }

    private String parameterSlice(String statement, int matchStart, int matchEnd) {
        if (statement == null || statement.isEmpty()) {
            return "";
        }
        int start = Math.max(0, Math.min(matchStart, statement.length()));
        while (start > 0) {
            char current = statement.charAt(start - 1);
            if (current == ',' || current == '(' || current == '\n') {
                break;
            }
            start--;
        }
        int end = Math.max(0, Math.min(matchEnd, statement.length()));
        while (end < statement.length()) {
            char current = statement.charAt(end);
            if (current == ',' || current == ')' || current == '\n') {
                break;
            }
            end++;
        }
        return statement.substring(start, end);
    }

    private String extractPatternRegexp(String declaration) {
        Matcher matcher = Pattern.compile("(?is)@Pattern\\s*\\(([^)]*)\\)").matcher(declaration);
        if (!matcher.find()) {
            return "";
        }
        Matcher valueMatcher = Pattern.compile("(?is)(?:regexp\\s*=\\s*)?\"((?:\\\\.|[^\\\\\"])*)\"")
                .matcher(matcher.group(1));
        return valueMatcher.find() ? valueMatcher.group(1) : "";
    }

    private boolean isNumericRegex(String regex) {
        if (regex == null || regex.trim().isEmpty()) {
            return false;
        }
        String lower = regex.toLowerCase(Locale.ROOT);
        return (lower.contains("\\d") || lower.contains("[0-9]"))
                && !lower.contains(".")
                && !lower.contains("|")
                && !lower.contains("[^");
    }

    private boolean isLiteralChoiceRegex(String regex) {
        if (regex == null || regex.trim().isEmpty() || regex.indexOf('|') < 0) {
            return false;
        }
        String normalized = regex.trim()
                .replace("^", "")
                .replace("$", "")
                .replace("(?:", "(");
        while (normalized.startsWith("(") && normalized.endsWith(")") && normalized.length() > 1) {
            normalized = normalized.substring(1, normalized.length() - 1).trim();
        }
        if (normalized.contains("[") || normalized.contains("]") || normalized.contains("*")
                || normalized.contains("+") || normalized.contains("?") || normalized.contains(".")) {
            return false;
        }
        for (String choice : normalized.split("\\|")) {
            if (!choice.matches("[A-Za-z0-9_ -]+")) {
                return false;
            }
        }
        return true;
    }

    private boolean isEnumValueConversion(String expression) {
        if (expression == null || !expression.matches("(?s)^\\s*[A-Z][A-Za-z0-9_$.]*\\.valueOf\\s*\\(.*")) {
            return false;
        }
        return !expression.trim().startsWith("String.valueOf");
    }

    private boolean containsAnyIdentifier(String text, Set<String> identifiers) {
        if (identifiers == null || identifiers.isEmpty()) {
            return false;
        }
        for (String identifier : identifiers) {
            if (containsIdentifier(text, identifier)) {
                return true;
            }
        }
        return false;
    }

    private boolean containsIdentifier(String text, String identifier) {
        if (text == null || identifier == null || identifier.isEmpty()) {
            return false;
        }
        return Pattern.compile("(?<![A-Za-z0-9_$])" + Pattern.quote(identifier) + "(?![A-Za-z0-9_$])")
                .matcher(text).find();
    }

    /** Remove literal contents but retain JavaScript/Python interpolation expressions. */
    private String textWithInterpolationExpressions(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder result = new StringBuilder(text.length());
        char quote = 0;
        boolean escaped = false;
        boolean interpolationString = false;
        int interpolationDepth = 0;
        for (int i = 0; i < text.length(); i++) {
            char current = text.charAt(i);
            if (quote == 0) {
                if (current == '\'' || current == '"' || current == '`') {
                    quote = current;
                    interpolationString = current == '`'
                            || (i > 0 && (text.charAt(i - 1) == 'f' || text.charAt(i - 1) == 'F'));
                    result.append(' ');
                } else {
                    result.append(current);
                }
                continue;
            }

            if (escaped) {
                escaped = false;
                result.append(interpolationDepth > 0 ? current : ' ');
            } else if (current == '\\') {
                escaped = true;
                result.append(' ');
            } else if (current == quote && interpolationDepth == 0) {
                quote = 0;
                interpolationString = false;
                result.append(' ');
            } else if (interpolationString && quote == '`' && current == '$'
                    && i + 1 < text.length() && text.charAt(i + 1) == '{') {
                interpolationDepth = 1;
                result.append("  ");
                i++;
            } else if (interpolationString && quote != '`' && current == '{' && interpolationDepth == 0) {
                interpolationDepth = 1;
                result.append(' ');
            } else if (interpolationDepth > 0 && current == '{') {
                interpolationDepth++;
                result.append(current);
            } else if (interpolationDepth > 0 && current == '}') {
                interpolationDepth--;
                result.append(' ');
            } else {
                result.append(interpolationDepth > 0 ? current : ' ');
            }
        }
        return result.toString();
    }

    private String[] stripComments(String[] lines, String language) {
        String[] stripped = new String[lines.length];
        boolean inBlockComment = false;
        boolean hashComments = "python".equals(language) || "php".equals(language);
        for (int lineIndex = 0; lineIndex < lines.length; lineIndex++) {
            String line = lines[lineIndex];
            StringBuilder result = new StringBuilder(line.length());
            char quote = 0;
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char current = line.charAt(i);
                char next = i + 1 < line.length() ? line.charAt(i + 1) : 0;
                if (inBlockComment) {
                    if (current == '*' && next == '/') {
                        inBlockComment = false;
                        result.append("  ");
                        i++;
                    } else {
                        result.append(' ');
                    }
                    continue;
                }
                if (quote != 0) {
                    result.append(current);
                    if (escaped) {
                        escaped = false;
                    } else if (current == '\\') {
                        escaped = true;
                    } else if (current == quote) {
                        quote = 0;
                    }
                    continue;
                }
                if (current == '\'' || current == '"' || current == '`') {
                    quote = current;
                    result.append(current);
                } else if (current == '/' && next == '*') {
                    inBlockComment = true;
                    result.append("  ");
                    i++;
                } else if (current == '/' && next == '/') {
                    break;
                } else if (hashComments && current == '#') {
                    break;
                } else {
                    result.append(current);
                }
            }
            stripped[lineIndex] = result.toString();
        }
        return stripped;
    }

    private List<LogicalStatement> buildLogicalStatements(String[] lines, String language) {
        List<LogicalStatement> statements = new ArrayList<LogicalStatement>();
        StringBuilder buffer = new StringBuilder();
        int startLine = -1;
        int parentheses = 0;
        int brackets = 0;

        for (int lineIndex = 0; lineIndex < lines.length; lineIndex++) {
            String line = lines[lineIndex];
            if (buffer.length() == 0 && line.trim().isEmpty()) {
                continue;
            }
            if (startLine < 0) {
                startLine = lineIndex + 1;
            }

            char quote = 0;
            boolean escaped = false;
            for (int i = 0; i < line.length(); i++) {
                char current = line.charAt(i);
                if (startLine < 0 && !Character.isWhitespace(current)) {
                    startLine = lineIndex + 1;
                }
                buffer.append(current);
                if (quote != 0) {
                    if (escaped) {
                        escaped = false;
                    } else if (current == '\\') {
                        escaped = true;
                    } else if (current == quote) {
                        quote = 0;
                    }
                    continue;
                }
                if (current == '\'' || current == '"' || current == '`') {
                    quote = current;
                } else if (current == '(') {
                    parentheses++;
                } else if (current == ')') {
                    parentheses--;
                } else if (current == '[') {
                    brackets++;
                } else if (current == ']') {
                    brackets--;
                } else if (current == ';' && parentheses <= 0 && brackets <= 0) {
                    addLogicalStatement(statements, buffer,
                            startLine > 0 ? startLine : lineIndex + 1, lines);
                    startLine = -1;
                }
            }

            String trimmed = line.trim();
            if (buffer.length() > 0) {
                buffer.append('\n');
            }
            if (buffer.length() > 0 && parentheses <= 0 && brackets <= 0
                    && shouldEndAtNewline(trimmed, language)) {
                addLogicalStatement(statements, buffer, startLine, lines);
                startLine = -1;
                parentheses = 0;
                brackets = 0;
            }
        }
        if (buffer.length() > 0) {
            addLogicalStatement(statements, buffer, startLine > 0 ? startLine : 1, lines);
        }
        return statements;
    }

    private boolean shouldEndAtNewline(String trimmed, String language) {
        if (trimmed.isEmpty()) {
            return false;
        }
        if (trimmed.startsWith("@") && !trimmed.endsWith("{")
                && !trimmed.matches("(?s).*\\bdef\\s+[A-Za-z_][A-Za-z0-9_]*\\s*\\(.*")) {
            return false;
        }
        if (trimmed.endsWith("+") || trimmed.endsWith(",") || trimmed.endsWith(".")
                || trimmed.endsWith("=") || trimmed.endsWith("\\")
                || trimmed.endsWith("&&") || trimmed.endsWith("||")) {
            return false;
        }
        if ("python".equals(language)) {
            return true;
        }
        return trimmed.endsWith("{") || trimmed.endsWith("}") || !trimmed.endsWith("(");
    }

    private void addLogicalStatement(List<LogicalStatement> statements,
                                     StringBuilder buffer,
                                     int startLine,
                                     String[] sourceLines) {
        String text = buffer.toString().trim();
        if (!text.isEmpty()) {
            int indent = leadingIndent(sourceLines[Math.max(0, Math.min(sourceLines.length - 1, startLine - 1))]);
            statements.add(new LogicalStatement(text, startLine, indent));
        }
        buffer.setLength(0);
    }

    private void assignScopes(List<LogicalStatement> statements, String language) {
        if ("python".equals(language)) {
            assignPythonScopes(statements);
            return;
        }

        Deque<ScopeFrame> scopes = new ArrayDeque<ScopeFrame>();
        int braceDepth = 0;
        for (LogicalStatement statement : statements) {
            String methodName = declaredMethodName(statement.text, language, statement.startLine);
            if (methodName != null) {
                ScopeFrame frame = new ScopeFrame(methodName + "@" + statement.startLine, methodName, braceDepth, -1);
                scopes.push(frame);
                statement.scopeId = frame.scopeId;
                statement.methodName = methodName;
            } else if (!scopes.isEmpty()) {
                statement.scopeId = scopes.peek().scopeId;
                statement.methodName = scopes.peek().methodName;
            }

            braceDepth += structuralBraceDelta(statement.text);
            while (!scopes.isEmpty() && braceDepth <= scopes.peek().baseBraceDepth) {
                scopes.pop();
            }
        }
    }

    private void assignPythonScopes(List<LogicalStatement> statements) {
        ScopeFrame current = null;
        for (LogicalStatement statement : statements) {
            String methodName = declaredMethodName(statement.text, "python", statement.startLine);
            if (methodName != null) {
                current = new ScopeFrame(methodName + "@" + statement.startLine,
                        methodName, -1, statement.indent);
            } else if (current != null && statement.indent <= current.indent
                    && !statement.text.trim().startsWith("@")) {
                current = null;
            }
            if (current != null) {
                statement.scopeId = current.scopeId;
                statement.methodName = current.methodName;
            }
        }
    }

    private String declaredMethodName(String statement, String language, int lineNumber) {
        // 方法签名不可能出现在超长逻辑语句里；同时防御极端内容形态的回溯放大
        //（实测 room.js 2KB 级语句曾令旧 JAVA_METHOD_PATTERN 单核回溯数分钟）
        if (statement == null || statement.length() > 4000) {
            return null;
        }
        if ("python".equals(language)) {
            Matcher python = PYTHON_FUNCTION_PATTERN.matcher(statement);
            return python.find() ? python.group(1) : null;
        }
        Matcher java = JAVA_METHOD_PATTERN.matcher(statement);
        if (java.find() && !isControlKeyword(java.group(1))) {
            return java.group(1);
        }
        Matcher javascript = JAVASCRIPT_FUNCTION_PATTERN.matcher(statement);
        if (javascript.find()) {
            return javascript.group(1);
        }
        Matcher arrow = JAVASCRIPT_ARROW_PATTERN.matcher(statement);
        if (arrow.find()) {
            return arrow.group(1) != null ? arrow.group(1) : "callback@" + lineNumber;
        }
        return null;
    }

    private boolean isControlKeyword(String name) {
        return "if".equals(name) || "for".equals(name) || "while".equals(name)
                || "switch".equals(name) || "catch".equals(name) || "synchronized".equals(name);
    }

    private int structuralBraceDelta(String text) {
        int delta = 0;
        char quote = 0;
        boolean escaped = false;
        for (int i = 0; i < text.length(); i++) {
            char current = text.charAt(i);
            if (quote != 0) {
                if (escaped) {
                    escaped = false;
                } else if (current == '\\') {
                    escaped = true;
                } else if (current == quote) {
                    quote = 0;
                }
            } else if (current == '\'' || current == '"' || current == '`') {
                quote = current;
            } else if (current == '{') {
                delta++;
            } else if (current == '}') {
                delta--;
            }
        }
        return delta;
    }

    private int leadingIndent(String line) {
        int indent = 0;
        while (indent < line.length() && (line.charAt(indent) == ' ' || line.charAt(indent) == '\t')) {
            indent++;
        }
        return indent;
    }

    private List<String> splitTopLevel(String text, char delimiter) {
        List<String> parts = new ArrayList<String>();
        StringBuilder part = new StringBuilder();
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char current = text.charAt(i);
            if (current == '(' || current == '<' || current == '[' || current == '{') {
                depth++;
            } else if (current == ')' || current == '>' || current == ']' || current == '}') {
                depth--;
            }
            if (current == delimiter && depth == 0) {
                parts.add(part.toString());
                part.setLength(0);
            } else {
                part.append(current);
            }
        }
        parts.add(part.toString());
        return parts;
    }

    private FlowState getOrCreateFlowState(Map<String, FlowState> states, String scopeId) {
        FlowState state = states.get(scopeId);
        if (state == null) {
            state = new FlowState();
            states.put(scopeId, state);
        }
        return state;
    }

    private boolean supports(String language, String filePath) {
        String normalized = normalizeLanguage(language, filePath);
        return "java".equals(normalized)
                || "javascript".equals(normalized)
                || "typescript".equals(normalized)
                || "python".equals(normalized)
                || "php".equals(normalized);
    }

    private String normalizeLanguage(String language, String filePath) {
        String normalized = language == null ? "" : language.trim().toLowerCase(Locale.ROOT);
        if ("js".equals(normalized) || "jsx".equals(normalized) || "node".equals(normalized)) {
            return "javascript";
        }
        if ("ts".equals(normalized) || "tsx".equals(normalized)) {
            return "typescript";
        }
        if ("py".equals(normalized)) {
            return "python";
        }
        if ("jsp".equals(normalized)) {
            return "java";
        }
        if (!normalized.isEmpty()) {
            return normalized;
        }
        String lowerPath = filePath == null ? "" : filePath.toLowerCase(Locale.ROOT);
        if (lowerPath.endsWith(".java")) {
            return "java";
        }
        // TODO-178：JSP 脚本段按 Java 语义走语句级污点（内建 request 对象同为污点源口径）
        if (lowerPath.endsWith(".jsp")) {
            return "java";
        }
        if (lowerPath.endsWith(".js") || lowerPath.endsWith(".jsx") || lowerPath.endsWith(".mjs")
                || lowerPath.endsWith(".cjs")) {
            return "javascript";
        }
        if (lowerPath.endsWith(".ts") || lowerPath.endsWith(".tsx")) {
            return "typescript";
        }
        if (lowerPath.endsWith(".py")) {
            return "python";
        }
        if (lowerPath.endsWith(".php")) {
            return "php";
        }
        return normalized;
    }

    private void addFinding(List<VulnerabilityDTO> findings,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String reason) {
        String fingerprint = TYPE + ":" + lineNumber;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(TYPE);
        vulnerability.setSeverity(SEVERITY);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setFile(filePath);
        vulnerability.setMethodName(methodName != null ? methodName : "");
        vulnerability.setHit(Boolean.TRUE);
        vulnerability.setDescription(DESCRIPTION + "（" + reason + "）");
        vulnerability.setRecommendation(RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        findings.add(vulnerability);
    }

    private static final class LogicalStatement {
        private final String text;
        private final int startLine;
        private final int indent;
        private String scopeId = "file";
        private String methodName = "";

        private LogicalStatement(String text, int startLine, int indent) {
            this.text = text;
            this.startLine = startLine;
            this.indent = indent;
        }
    }

    private static final class ScopeFrame {
        private final String scopeId;
        private final String methodName;
        private final int baseBraceDepth;
        private final int indent;

        private ScopeFrame(String scopeId, String methodName, int baseBraceDepth, int indent) {
            this.scopeId = scopeId;
            this.methodName = methodName;
            this.baseBraceDepth = baseBraceDepth;
            this.indent = indent;
        }
    }

    private static final class Assignment {
        private final String variableName;
        private final String operator;
        private final String expression;

        private Assignment(String variableName, String operator, String expression) {
            this.variableName = variableName;
            this.operator = operator;
            this.expression = expression;
        }
    }

    private static final class FlowState {
        private final Set<String> taintedVariables = new HashSet<String>();
        private final Set<String> sqlCandidates = new HashSet<String>();
        private final Map<String, UnsafeSqlValue> unsafeSqlValues =
                new LinkedHashMap<String, UnsafeSqlValue>();
    }

    private static final class UnsafeSqlValue {
        private final int evidenceLine;
        private final String methodName;
        private final String reason;

        private UnsafeSqlValue(int evidenceLine, String methodName, String reason) {
            this.evidenceLine = evidenceLine;
            this.methodName = methodName;
            this.reason = reason;
        }
    }
}
