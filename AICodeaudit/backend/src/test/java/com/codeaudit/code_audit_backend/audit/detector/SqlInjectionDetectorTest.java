package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SqlInjectionDetectorTest {
    private final SqlInjectionDetector detector = new SqlInjectionDetector();

    @Test
    void detectsJavaRequestParameterConcatenatedIntoSql() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("SQL_INJECTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
        assertEquals("demo/Demo.java", findings.get(0).getFile());
    }

    @Test
    void tracksTaintThroughStringBuilderAppend() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    StringBuilder sb = new StringBuilder(\"select * from users where id=\");\n"
                + "    sb.append(id);\n"
                + "    String sql = sb.toString();\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("search", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void ignoresUntaintedSqlConcatenation() {
        String code = "public class Demo {\n"
                + "  public void search() {\n"
                + "    String id = \"1\";\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresRequestSourceTextInsideStringLiteral() {
        String code = "public class Demo {\n"
                + "  public void search() {\n"
                + "    String id = \"request.getParameter('id')\";\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresRequestParamConcatenatedIntoSqlThatIsNeverExecuted() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "import org.springframework.web.bind.annotation.RequestParam;\n"
                + "public class SqlDataController {\n"
                + "  @GetMapping(\"/search\")\n"
                + "  public void search(@RequestParam String keyword) {\n"
                + "    String simulatedSql = \"SELECT id, name, email, role FROM users WHERE name LIKE '%\" + keyword + \"%\'\";\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/SqlDataController.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresLoginSqlThatIsOnlyRenderedForDiagnostics() {
        String code = "import org.springframework.web.bind.annotation.PostMapping;\n"
                + "import org.springframework.web.bind.annotation.RequestParam;\n"
                + "public class LoginController {\n"
                + "  @PostMapping(\"/login\")\n"
                + "  public void login(@RequestParam String username, @RequestParam String password) {\n"
                + "    String simulatedSql = \"SELECT * FROM users WHERE username='\" + (username != null ? username : \"\") + \"' AND password='\" + (password != null ? password : \"\") + \"'\";\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/LoginController.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsJavaScriptTemplateSqlWithRequestData() {
        String code = "const name = req.query.name;\n"
                + "db.query(`select * from users where name = '${name}'`);";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript");

        assertFalse(findings.isEmpty());
        assertEquals("2", findings.get(0).getLine());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void ignoresParameterizedQueries() {
        String code = "String id = request.getParameter(\"id\");\n"
                + "PreparedStatement ps = conn.prepareStatement(\"select * from users where id = ?\");\n"
                + "ps.setString(1, id);";

        List<VulnerabilityDTO> findings = detector.detect(code, "java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsMultilineJavaSqlConstruction() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String keyword = request.getParameter(\"keyword\");\n"
                + "    String sql = \"select * from users \" +\n"
                + "        \"where name like '%\" + keyword + \"%'\";\n"
                + "    statement.executeQuery(\n"
                + "        sql\n"
                + "    );\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void ignoresTaintedSqlNamedVariableWithoutSqlContext() {
        String code = "public class Demo {\n"
                + "  public void run(HttpServletRequest request) {\n"
                + "    String sql = request.getParameter(\"sql\");\n"
                + "    statement.execute(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsSpringHandlerParameterWithoutExplicitRequestParam() {
        String code = "public class DemoController {\n"
                + "  @GetMapping(\"/search\")\n"
                + "  public void search(String keyword) {\n"
                + "    String sql = \"select * from users where name='\" + keyword + \"'\";\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/DemoController.java");

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsJavaScriptDestructuredRequestValue() {
        String code = "function search(req, res) {\n"
                + "  const { name: userName } = req.query;\n"
                + "  const sql = `select * from users where name = '${userName}'`;\n"
                + "  db.query(sql);\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", "search.js");

        assertFalse(findings.isEmpty());
        assertEquals("3", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void detectsPythonFStringAtCursorExecute() {
        String code = "from flask import request\n"
                + "def search():\n"
                + "    name = request.args.get('name')\n"
                + "    sql = f\"select * from users where name = '{name}'\"\n"
                + "    cursor.execute(sql)\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "python", "app.py");

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void ignoresPythonDbApiParameterBinding() {
        String code = "from flask import request\n"
                + "def search():\n"
                + "    name = request.args.get('name')\n"
                + "    cursor.execute(\"select * from users where name = %s\", (name,))\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "python", "app.py");

        assertTrue(findings.isEmpty());
    }

    @Test
    void doesNotLeakTaintAcrossJavaMethods() {
        String code = "public class Demo {\n"
                + "  public void collect(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "  }\n"
                + "  public void internalQuery() {\n"
                + "    String id = \"1\";\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresBusinessMethodNamedUpdate() {
        String code = "public class DemoController {\n"
                + "  public void rename(HttpServletRequest request) {\n"
                + "    String name = request.getParameter(\"name\");\n"
                + "    accountService.update(name);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/DemoController.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresSqlLookingTextInsideComments() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    /* statement.executeQuery(\"select * from users where id=\" + id); */\n"
                + "    // db.query(\"select * from users where id=\" + id);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresNumericNarrowingBeforeSqlConcatenation() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    int id = Integer.parseInt(request.getParameter(\"id\"));\n"
                + "    String sql = \"select * from users where id=\" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresUnsafeSqlValueOverwrittenBeforeExecution() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    String sql = \"select * from users where id=\" + id;\n"
                + "    sql = \"select * from users where active = true\";\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresTaintedValueOverwrittenBeforeSqlConstruction() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    id = \"1\";\n"
                + "    String sql = \"select * from users where id=\" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresFixedLiteralWhitelistChoice() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String requestedDirection = request.getParameter(\"direction\");\n"
                + "    String direction = \"desc\".equalsIgnoreCase(requestedDirection) ? \"DESC\" : \"ASC\";\n"
                + "    String sql = \"select * from users order by created_at \" + direction;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsSecondStatementOnSamePhysicalLine() {
        String code = "public class Demo {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String id = request.getParameter(\"id\"); String sql = \"select * from users where id=\" + id; statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("3", findings.get(0).getLine());
    }

    @Test
    void ignoresTaintedBusinessFilterPassedToRepositoryQuery() {
        String code = "public class DemoController {\n"
                + "  public void search(HttpServletRequest request) {\n"
                + "    String filter = request.getParameter(\"filter\");\n"
                + "    accountRepository.query(filter);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/DemoController.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresTaintedOrmCriteriaObject() {
        String code = "function search(req, res) {\n"
                + "  const criteria = { where: { name: req.query.name } };\n"
                + "  db.query(criteria);\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", "search.js");

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsExtendedJdbcExecutionApis() {
        String code = "public class Demo {\n"
                + "  public void runBatch(HttpServletRequest request, Statement statement) throws Exception {\n"
                + "    String table = request.getParameter(\"table\");\n"
                + "    String sql = \"delete from \".concat(table);\n"
                + "    statement.addBatch(sql);\n"
                + "  }\n"
                + "  public void runLargeUpdate(HttpServletRequest request, Statement statement) throws Exception {\n"
                + "    String table = request.getParameter(\"table\");\n"
                + "    String sql = \"delete from \".concat(table);\n"
                + "    statement.executeLargeUpdate(sql);\n"
                + "  }\n"
                + "  public void runCall(HttpServletRequest request, Connection connection) throws Exception {\n"
                + "    String procedure = request.getParameter(\"procedure\");\n"
                + "    String sql = \"call \" + procedure + \"(?)\";\n"
                + "    connection.prepareCall(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertEquals(3, findings.size());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("runBatch", findings.get(0).getMethodName());
        assertEquals("9", findings.get(1).getLine());
        assertEquals("runLargeUpdate", findings.get(1).getMethodName());
        assertEquals("14", findings.get(2).getLine());
        assertEquals("runCall", findings.get(2).getMethodName());
    }

    @Test
    void detectsMessageFormatAtHibernateJdbiAndJooqApis() {
        String code = "public class Demo {\n"
                + "  public void runHibernate(HttpServletRequest request) {\n"
                + "    String order = request.getParameter(\"order\");\n"
                + "    String sql = MessageFormat.format(\"select * from users order by {0}\", order);\n"
                + "    session.createSelectionQuery(sql);\n"
                + "  }\n"
                + "  public void runJdbi(HttpServletRequest request) {\n"
                + "    String order = request.getParameter(\"order\");\n"
                + "    String sql = MessageFormat.format(\"select * from users order by {0}\", order);\n"
                + "    handle.createUpdate(sql);\n"
                + "  }\n"
                + "  public void runJooq(HttpServletRequest request) {\n"
                + "    String order = request.getParameter(\"order\");\n"
                + "    String sql = MessageFormat.format(\"select * from users order by {0}\", order);\n"
                + "    dslContext.fetch(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertEquals(3, findings.size());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("runHibernate", findings.get(0).getMethodName());
        assertEquals("9", findings.get(1).getLine());
        assertEquals("runJdbi", findings.get(1).getMethodName());
        assertEquals("14", findings.get(2).getLine());
        assertEquals("runJooq", findings.get(2).getMethodName());
    }

    @Test
    void detectsSpringJdbcClientRawSql() {
        String code = "public class Demo {\n"
                + "  public void run(HttpServletRequest request) {\n"
                + "    String table = request.getParameter(\"table\");\n"
                + "    String sql = \"select * from \" + table;\n"
                + "    jdbcClient.sql(sql).query(Object.class).list();\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertEquals(1, findings.size());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsPrismaUnsafeRawSql() {
        String code = "async function search(req) {\n"
                + "  const sql = `select * from users where name = '${req.query.name}'`;\n"
                + "  return prisma.$queryRawUnsafe(sql);\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", "search.js");

        assertEquals(1, findings.size());
        assertEquals("2", findings.get(0).getLine());
        assertEquals("search", findings.get(0).getMethodName());
    }

    @Test
    void ignoresPrismaParameterizedTaggedTemplate() {
        String code = "async function search(req) {\n"
                + "  const name = req.query.name;\n"
                + "  return prisma.$queryRaw`select * from users where name = ${name}`;\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", "search.js");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresLocalParamsMapLookupAsRequestSource() {
        String code = "function render() {\n"
                + "  const params = { id: \"1\" };\n"
                + "  const id = params[\"id\"];\n"
                + "  const sql = \"select * from users where id = \" + id;\n"
                + "  db.query(sql);\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "javascript", "render.js");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresUnqualifiedBusinessMethodWithDatabaseLikeName() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String value) {\n"
                + "    String sql = \"select * from users where id = \" + value;\n"
                + "    executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresGenericBusinessObjectsWithDatabaseLikeMethods() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String value) {\n"
                + "    String sql = \"select * from users where id = \" + value;\n"
                + "    metricsEngine.execute(sql);\n"
                + "    auditRepository.update(sql);\n"
                + "    objects.query(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void stillDetectsKnownJdbcReceiverWithPreparedStatementAlias() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String value, PreparedStatement ps) throws Exception {\n"
                + "    String sql = \"select * from users where id = \" + value;\n"
                + "    ps.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertFalse(findings.isEmpty());
    }

    @Test
    void ignoresControllerDependencyParameterAsUserInput() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String value, UserService service, Statement statement) {\n"
                + "    String sql = \"select * from users where id = \" + service.getId();\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresRequestAnnotationTextInsideStringLiteral() {
        String code = "public class Demo {\n"
                + "  public void run(HttpServletRequest request) {\n"
                + "    String documentation = \"@RequestParam String fake\";\n"
                + "    String sql = \"select * from users where id = \" + fake;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresBooleanNarrowingBeforeSqlConcatenation() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String active, Statement statement) {\n"
                + "    boolean enabled = Boolean.parseBoolean(active);\n"
                + "    String sql = \"select * from users where enabled=\" + enabled;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresEnumValueConversionBeforeStructuralSqlConcatenation() {
        String code = "import org.springframework.web.bind.annotation.GetMapping;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(String order, Statement statement) {\n"
                + "    SortOrder direction = SortOrder.valueOf(order);\n"
                + "    String sql = \"select * from users order by created_at \" + direction.name();\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresNumericControllerBindingBeforeSqlConcatenation() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(@RequestParam Integer id, Statement statement) {\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresNumericPatternValidatedRequestParam() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "import javax.validation.constraints.Pattern;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(@RequestParam @Pattern(regexp = \"^\\\\d+$\") String id, Statement statement) {\n"
                + "    String sql = \"select * from users where id = \" + id;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresLiteralChoicePatternValidatedOrderDirection() {
        String code = "import org.springframework.web.bind.annotation.*;\n"
                + "import javax.validation.constraints.Pattern;\n"
                + "public class Demo {\n"
                + "  @GetMapping(\"/run\")\n"
                + "  public void run(@RequestParam @Pattern(regexp = \"^(ASC|DESC)$\") String direction, Statement statement) {\n"
                + "    String sql = \"select * from users order by created_at \" + direction;\n"
                + "    statement.executeQuery(sql);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "demo/Demo.java");

        assertTrue(findings.isEmpty());
    }

    @Test
    void jspScriptletSqlInjectionDetected() {
        // TODO-178：JSP 脚本段按 Java 语句级污点（request 内建对象）
        String jsp = "<%@ page import=\"java.sql.*\" %>\n"
                + "<%\n"
                + "    String id = request.getParameter(\"id\");\n"
                + "    Connection conn = DriverManager.getConnection(\"jdbc:mysql://db/app\");\n"
                + "    Statement stmt = conn.createStatement();\n"
                + "    ResultSet rs = stmt.executeQuery(\"select * from users where id = \" + id);\n"
                + "%>";

        List<VulnerabilityDTO> findings = detector.detect(jsp, null, "list.jsp");

        assertFalse(findings.isEmpty(), "JSP 脚本段拼接查询应命中 SQL 注入");
    }
}
