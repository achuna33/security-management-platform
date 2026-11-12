package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MyBatisSqlInjectionDetectorTest {
    private final MyBatisSqlInjectionDetector detector = new MyBatisSqlInjectionDetector();

    @Test
    void detectsDollarPlaceholderInMapperXml() {
        String code = "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"listUsers\">select * from users order by ${sort}</select>\n"
                + "</mapper>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/mapper/UserMapper.xml"
        );

        assertFalse(findings.isEmpty());
        assertEquals("2", findings.get(0).getLine());
    }

    @Test
    void detectsDollarPlaceholderInMapperXmlWithExternalDtd() {
        String code = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE mapper PUBLIC \"-//mybatis.org//DTD Mapper 3.0//EN\" "
                + "\"http://mybatis.org/dtd/mybatis-3-mapper.dtd\">\n"
                + "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"listUsers\">select * from users order by ${sort}</select>\n"
                + "</mapper>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/mapper/UserMapper.xml"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void aggregatesMbgExamplePlaceholdersIntoSingleLowFinding() {
        // MBG（MyBatis Generator）Example 模板：criterion.* / orderByClause / distinct
        String code = "<mapper namespace=\"demo.UserExampleMapper\">\n"
                + "  <select id=\"selectByExample\">\n"
                + "    <if test=\"criterion.noValue\">\n"
                + "      and ${criterion.condition}\n"
                + "    </if>\n"
                + "    <if test=\"criterion.singleValue\">\n"
                + "      and ${criterion.condition} #{criterion.value}\n"
                + "    </if>\n"
                + "    <if test=\"criterion.betweenValue\">\n"
                + "      and ${criterion.condition} #{criterion.value} and #{criterion.secondValue}\n"
                + "    </if>\n"
                + "    <if test=\"distinct\">${distinct}</if>\n"
                + "    order by ${orderByClause}\n"
                + "  </select>\n"
                + "</mapper>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/mapper/UserExampleMapper.xml"
        );

        assertEquals(1, findings.size());
        VulnerabilityDTO aggregated = findings.get(0);
        assertEquals("SQL_INJECTION", aggregated.getType());
        assertEquals("low", aggregated.getSeverity());
        assertEquals(Boolean.FALSE, aggregated.getHit());
        assertEquals("mybatis-sql-injection-mbg-template", aggregated.getSlink());
        assertEquals("mbg-template", aggregated.getMethodName());
        // 首个占位符出现在第 4 行
        assertEquals("4", aggregated.getLine());
        // 聚合描述需包含各占位符种类与命中次数（criterion.condition×3、orderByClause×1、distinct×1）
        assertTrue(aggregated.getDescription().contains("${criterion.condition}×3"));
        assertTrue(aggregated.getDescription().contains("${orderByClause}×1"));
        assertTrue(aggregated.getDescription().contains("${distinct}×1"));
    }

    @Test
    void keepsNonTemplatePlaceholdersAsSeparateHighFindings() {
        // ${order} 可能是真实用户参数，不能被 MBG 模板降级吞掉
        String code = "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"listUsers\">\n"
                + "    select * from users\n"
                + "    <if test=\"criterion.noValue\">and ${criterion.condition}</if>\n"
                + "    order by ${order}\n"
                + "  </select>\n"
                + "</mapper>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/mapper/UserMapper.xml"
        );

        assertEquals(2, findings.size());
        VulnerabilityDTO templateFinding = findings.stream()
                .filter(f -> "mybatis-sql-injection-mbg-template".equals(f.getSlink()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少 MBG 聚合发现"));
        assertEquals("low", templateFinding.getSeverity());
        VulnerabilityDTO realParamFinding = findings.stream()
                .filter(f -> "mybatis-sql-injection".equals(f.getSlink()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少非模板占位符发现"));
        assertEquals("high", realParamFinding.getSeverity());
        assertEquals("5", realParamFinding.getLine());
        assertTrue(realParamFinding.getDescription().contains("${order}"));
    }

    @Test
    void ignoresPomXmlMavenPlaceholders() {
        String code = "<project>\n"
                + "  <properties>\n"
                + "    <mybatis.version>${mybatis.version}</mybatis.version>\n"
                + "  </properties>\n"
                + "</project>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "pom.xml"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresSpringApplicationContextXmlPlaceholders() {
        String code = "<beans>\n"
                + "  <bean id=\"dataSource\" class=\"org.springframework.jndi.JndiObjectFactoryBean\">\n"
                + "    <property name=\"jndiName\" value=\"${jdbc.jndiName}\"/>\n"
                + "  </bean>\n"
                + "</beans>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/applicationContext.xml"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresNonMapperXmlPlaceholders() {
        String code = "<routes>\n"
                + "  <route id=\"billing\" uri=\"${billing.service.url}\"/>\n"
                + "</routes>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/routes/payment-routes.xml"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresMyBatisGlobalConfigPlaceholders() {
        // 取自实际 WAR 包的 mybatis-config.xml：`<mappers>` 引用 + `${jdbc.*}` 数据源属性占位符
        String code = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n"
                + "<!DOCTYPE configuration\n"
                + "        PUBLIC \"-//mybatis.org//DTD Config 3.0//EN\"\n"
                + "        \"http://mybatis.org/dtd/mybatis-3-config.dtd\">\n"
                + "<configuration>\n"
                + "    <settings>\n"
                + "        <setting name=\"mapUnderscoreToCamelCase\" value=\"true\"/>\n"
                + "    </settings>\n"
                + "    <environments default=\"slaveRead\">\n"
                + "        <environment id=\"masterWrite\">\n"
                + "            <dataSource type=\"UNPOOLED\">\n"
                + "                <property name=\"driver\" value=\"${jdbc.masterWrite.driver}\"/>\n"
                + "                <property name=\"url\" value=\"${jdbc.masterWrite.url}\"/>\n"
                + "                <property name=\"password\" value=\"${jdbc.masterWrite.password}\"/>\n"
                + "            </dataSource>\n"
                + "        </environment>\n"
                + "    </environments>\n"
                + "    <mappers>\n"
                + "        <mapper resource=\"mapper/usersMapper.xml\"/>\n"
                + "    </mappers>\n"
                + "</configuration>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "WEB-INF/classes/mybatis-config.xml"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresHashPlaceholderInMapperXml() {
        String code = "<mapper namespace=\"demo.UserMapper\">\n"
                + "  <select id=\"getUser\">select * from users where id = #{id}</select>\n"
                + "</mapper>";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "xml",
                "src/main/resources/mapper/UserMapper.xml"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresFixedLiteralChoiceUsedAsStructuralSqlWhitelist() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String requestedDirection) {\n"
                + "        String direction = \"desc\".equalsIgnoreCase(requestedDirection) ? \"DESC\" : \"ASC\";\n"
                + "        return \"select * from users order by created_at \" + direction;\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsDollarPlaceholderInMapperAnnotation() {
        String code = "import org.apache.ibatis.annotations.Mapper;\n"
                + "import org.apache.ibatis.annotations.Select;\n"
                + "@Mapper\n"
                + "public interface UserMapper {\n"
                + "    @Select({\"<script>\", \"select * from users order by ${sort}\", \"</script>\"})\n"
                + "    java.util.List<String> list(String sort);\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserMapper.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("5", findings.get(0).getLine());
    }

    @Test
    void ignoresDollarPlaceholderInPlainJavaSqlString() {
        String code = "public class QueryRenderer {\n"
                + "    public String render(String value) {\n"
                + "        return \"select * from users where id = ${value}\";\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/QueryRenderer.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsProviderMethodConcatenatingOrderByParameter() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        return \"select * from users order by \" + sort;\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("3", findings.get(0).getLine());
    }

    @Test
    void detectsProviderStyleSqlStringWithoutProviderNaming() {
        String code = "public class QueryFactory {\n"
                + "    public String build(String sort) {\n"
                + "        return \"select * from users order by \" + sort;\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/QueryFactory.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("3", findings.get(0).getLine());
    }

    @Test
    void toleratesUnparseableJavaProviderSource() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        if (sort > ) {\n"
                + "            return \"select * from users order by \" + sort;\n"
                + "        }\n"
                + "        return \"select * from users\";\n"
                + "    }\n"
                + "}";

        assertDoesNotThrow(new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() {
                detector.detect(code, "java", "src/main/java/demo/UserSqlProvider.java");
            }
        });
    }

    @Test
    void toleratesUnparseableHelperCallExpression() {
        assertDoesNotThrow(new org.junit.jupiter.api.function.Executable() {
            @Override
            public void execute() {
                MyBatisJavaAstAnalyzer.extractInvocations("SortHelper.resolve((String) )");
            }
        });
    }

    @Test
    void detectsProviderSqlBuilderUsingDynamicOrderBy() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String orderBy) {\n"
                + "        return new org.apache.ibatis.jdbc.SQL() {{\n"
                + "            SELECT(\"*\");\n"
                + "            FROM(\"users\");\n"
                + "            ORDER_BY(orderBy);\n"
                + "        }}.toString();\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("6", findings.get(0).getLine());
    }

    @Test
    void detectsDtoGetterFlowIntoStructuralSql() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(UserQuery query) {\n"
                + "        String sort = query.getSort();\n"
                + "        return \"select * from users order by \" + sort;\n"
                + "    }\n"
                + "    static class UserQuery { String getSort() { return null; } }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsDirectMapAccessInSqlBuilder() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(java.util.Map<String, Object> params) {\n"
                + "        return new org.apache.ibatis.jdbc.SQL() {{\n"
                + "            SELECT(\"*\");\n"
                + "            FROM(\"users\");\n"
                + "            ORDER_BY((String) params.get(\"sort\"));\n"
                + "        }}.toString();\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("6", findings.get(0).getLine());
    }

    @Test
    void ignoresWhitelistedOrderByParameter() {
        String code = "public class UserSqlProvider {\n"
                + "    private static final java.util.Set<String> ALLOWED_SORT_COLUMNS = new java.util.HashSet<String>();\n"
                + "    public String buildListSql(String sort) {\n"
                + "        if (ALLOWED_SORT_COLUMNS.contains(sort)) {\n"
                + "            return \"select * from users order by \" + sort;\n"
                + "        }\n"
                + "        return \"select * from users\";\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsHelperMethodReturningTaintedSortParameter() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = resolveSort(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    private String resolveSort(String sort) {\n"
                + "        return sort;\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresHelperMethodUsingSwitchWhitelist() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = resolveSort(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    private String resolveSort(String sort) {\n"
                + "        switch (sort) {\n"
                + "            case \"name\": return \"user_name\";\n"
                + "            case \"created\": return \"created_at\";\n"
                + "            default: return \"id\";\n"
                + "        }\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresHelperMethodUsingEnumValidation() {
        String code = "public class UserSqlProvider {\n"
                + "    enum SortField { NAME, CREATED }\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = resolveSort(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    private String resolveSort(String sort) {\n"
                + "        SortField field = SortField.valueOf(sort);\n"
                + "        if (field == SortField.NAME) {\n"
                + "            return \"user_name\";\n"
                + "        }\n"
                + "        return \"created_at\";\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsSameFileHelperClassReturningTaintedParameter() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    static class SortHelper {\n"
                + "        static String resolve(String sort) {\n"
                + "            return sort;\n"
                + "        }\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresSameFileHelperClassUsingWhitelistSwitch() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    static class SortHelper {\n"
                + "        static String resolve(String sort) {\n"
                + "            switch (sort) {\n"
                + "                case \"name\": return \"user_name\";\n"
                + "                case \"created\": return \"created_at\";\n"
                + "                default: return \"id\";\n"
                + "            }\n"
                + "        }\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsScopedHelperCallWithCastArgument() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(java.util.Map<String, Object> params) {\n"
                + "        String column = SortHelper.resolve((String) params.get(\"sort\"));\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    static class SortHelper {\n"
                + "        static String resolve(String sort) {\n"
                + "            return sort;\n"
                + "        }\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsNestedScopedHelperCall() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = Outer.SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    static class Outer {\n"
                + "        static class SortHelper {\n"
                + "            static String resolve(String sort) {\n"
                + "                return sort;\n"
                + "            }\n"
                + "        }\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertFalse(findings.isEmpty());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresHelperMethodUsingInlineAllowlist() {
        String code = "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = resolveSort(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "    private String resolveSort(String sort) {\n"
                + "        if (java.util.Arrays.asList(\"name\", \"created\").contains(sort)) {\n"
                + "            return sort;\n"
                + "        }\n"
                + "        return \"id\";\n"
                + "    }\n"
                + "}";

        List<VulnerabilityDTO> findings = detector.detect(
                code,
                "java",
                "src/main/java/demo/UserSqlProvider.java"
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsCrossFileProviderMethod() throws IOException {
        Path sourceRoot = Files.createTempDirectory("mybatis-provider-test")
                .resolve("src")
                .resolve("main")
                .resolve("java")
                .resolve("demo");
        Files.createDirectories(sourceRoot);

        Path mapperPath = sourceRoot.resolve("UserMapper.java");
        Path providerPath = sourceRoot.resolve("UserSqlProvider.java");

        String mapperCode = "package demo;\n"
                + "import org.apache.ibatis.annotations.SelectProvider;\n"
                + "public interface UserMapper {\n"
                + "    @SelectProvider(type = UserSqlProvider.class, method = \"buildListSql\")\n"
                + "    java.util.List<String> list(String sort);\n"
                + "}\n";
        String providerCode = "package demo;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        return \"select * from users order by \" + sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(mapperPath, mapperCode);
        writeJavaFile(providerPath, providerCode);

        List<VulnerabilityDTO> findings = detector.detect(
                mapperCode,
                "java",
                mapperPath.toString()
        );

        assertFalse(findings.isEmpty());
        assertEquals(providerPath.toString(), findings.get(0).getFile());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsCrossFileHelperMethod() throws IOException {
        Path sourceRoot = Files.createTempDirectory("mybatis-helper-test")
                .resolve("src")
                .resolve("main")
                .resolve("java")
                .resolve("demo");
        Files.createDirectories(sourceRoot);

        Path providerPath = sourceRoot.resolve("UserSqlProvider.java");
        Path helperPath = sourceRoot.resolve("SortHelper.java");

        String providerCode = "package demo;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "}\n";
        String helperCode = "package demo;\n"
                + "public class SortHelper {\n"
                + "    public static String resolve(String sort) {\n"
                + "        return sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(providerPath, providerCode);
        writeJavaFile(helperPath, helperCode);

        List<VulnerabilityDTO> findings = detector.detect(
                providerCode,
                "java",
                providerPath.toString()
        );

        assertFalse(findings.isEmpty());
        assertEquals(providerPath.toString(), findings.get(0).getFile());
        assertEquals("5", findings.get(0).getLine());
    }

    @Test
    void ignoresCrossFileHelperWhitelistMethod() throws IOException {
        Path sourceRoot = Files.createTempDirectory("mybatis-helper-whitelist-test")
                .resolve("src")
                .resolve("main")
                .resolve("java")
                .resolve("demo");
        Files.createDirectories(sourceRoot);

        Path providerPath = sourceRoot.resolve("UserSqlProvider.java");
        Path helperPath = sourceRoot.resolve("SortHelper.java");

        String providerCode = "package demo;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "}\n";
        String helperCode = "package demo;\n"
                + "public class SortHelper {\n"
                + "    public static String resolve(String sort) {\n"
                + "        switch (sort) {\n"
                + "            case \"name\": return \"user_name\";\n"
                + "            case \"created\": return \"created_at\";\n"
                + "            default: return \"id\";\n"
                + "        }\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(providerPath, providerCode);
        writeJavaFile(helperPath, helperCode);

        List<VulnerabilityDTO> findings = detector.detect(
                providerCode,
                "java",
                providerPath.toString()
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsCrossFileHelperViaWildcardImport() throws IOException {
        Path baseRoot = Files.createTempDirectory("mybatis-helper-wildcard-test")
                .resolve("src")
                .resolve("main")
                .resolve("java");
        Path providerDir = baseRoot.resolve("demo");
        Path helperDir = baseRoot.resolve("demo").resolve("helper");
        Files.createDirectories(providerDir);
        Files.createDirectories(helperDir);

        Path providerPath = providerDir.resolve("UserSqlProvider.java");
        Path helperPath = helperDir.resolve("SortHelper.java");

        String providerCode = "package demo;\n"
                + "import demo.helper.*;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = SortHelper.resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "}\n";
        String helperCode = "package demo.helper;\n"
                + "public class SortHelper {\n"
                + "    public static String resolve(String sort) {\n"
                + "        return sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(providerPath, providerCode);
        writeJavaFile(helperPath, helperCode);

        List<VulnerabilityDTO> findings = detector.detect(
                providerCode,
                "java",
                providerPath.toString()
        );

        assertFalse(findings.isEmpty());
        assertEquals(providerPath.toString(), findings.get(0).getFile());
        assertEquals("6", findings.get(0).getLine());
    }

    @Test
    void ignoresUnboundProviderMethodInSameProviderClass() throws IOException {
        Path sourceRoot = Files.createTempDirectory("mybatis-provider-binding-test")
                .resolve("src")
                .resolve("main")
                .resolve("java")
                .resolve("demo");
        Files.createDirectories(sourceRoot);

        Path mapperPath = sourceRoot.resolve("UserMapper.java");
        Path providerPath = sourceRoot.resolve("UserSqlProvider.java");

        String mapperCode = "package demo;\n"
                + "import org.apache.ibatis.annotations.SelectProvider;\n"
                + "public interface UserMapper {\n"
                + "    @SelectProvider(type = UserSqlProvider.class, method = \"safeSql\")\n"
                + "    java.util.List<String> list(String sort);\n"
                + "}\n";
        String providerCode = "package demo;\n"
                + "public class UserSqlProvider {\n"
                + "    public String safeSql(String sort) {\n"
                + "        return \"select * from users\";\n"
                + "    }\n"
                + "    public String dangerousSql(String sort) {\n"
                + "        return \"select * from users order by \" + sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(mapperPath, mapperCode);
        writeJavaFile(providerPath, providerCode);

        List<VulnerabilityDTO> findings = detector.detect(
                mapperCode,
                "java",
                mapperPath.toString()
        );

        assertTrue(findings.isEmpty());
    }

    @Test
    void detectsCrossFileHelperViaStaticImport() throws IOException {
        Path baseRoot = Files.createTempDirectory("mybatis-helper-static-import-test")
                .resolve("src")
                .resolve("main")
                .resolve("java");
        Path providerDir = baseRoot.resolve("demo");
        Path helperDir = baseRoot.resolve("demo").resolve("helper");
        Files.createDirectories(providerDir);
        Files.createDirectories(helperDir);

        Path providerPath = providerDir.resolve("UserSqlProvider.java");
        Path helperPath = helperDir.resolve("SortHelper.java");

        String providerCode = "package demo;\n"
                + "import static demo.helper.SortHelper.resolve;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(String sort) {\n"
                + "        String column = resolve(sort);\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "}\n";
        String helperCode = "package demo.helper;\n"
                + "public class SortHelper {\n"
                + "    public static String resolve(String sort) {\n"
                + "        return sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(providerPath, providerCode);
        writeJavaFile(helperPath, helperCode);

        List<VulnerabilityDTO> findings = detector.detect(
                providerCode,
                "java",
                providerPath.toString()
        );

        assertFalse(findings.isEmpty());
        assertEquals(providerPath.toString(), findings.get(0).getFile());
        assertEquals("6", findings.get(0).getLine());
    }

    @Test
    void detectsOverloadedCrossFileHelperMethodByCastType() throws IOException {
        Path baseRoot = Files.createTempDirectory("mybatis-helper-overload-test")
                .resolve("src")
                .resolve("main")
                .resolve("java");
        Path providerDir = baseRoot.resolve("demo");
        Path helperDir = baseRoot.resolve("demo").resolve("helper");
        Files.createDirectories(providerDir);
        Files.createDirectories(helperDir);

        Path providerPath = providerDir.resolve("UserSqlProvider.java");
        Path helperPath = helperDir.resolve("SortHelper.java");

        String providerCode = "package demo;\n"
                + "import demo.helper.SortHelper;\n"
                + "public class UserSqlProvider {\n"
                + "    public String buildListSql(java.util.Map<String, Object> params) {\n"
                + "        String column = SortHelper.resolve((String) params.get(\"sort\"));\n"
                + "        return \"select * from users order by \" + column;\n"
                + "    }\n"
                + "}\n";
        String helperCode = "package demo.helper;\n"
                + "public class SortHelper {\n"
                + "    public static String resolve(Integer sort) {\n"
                + "        return \"id\";\n"
                + "    }\n"
                + "    public static String resolve(String sort) {\n"
                + "        return sort;\n"
                + "    }\n"
                + "}\n";

        writeJavaFile(providerPath, providerCode);
        writeJavaFile(helperPath, helperCode);

        List<VulnerabilityDTO> findings = detector.detect(
                providerCode,
                "java",
                providerPath.toString()
        );

        assertFalse(findings.isEmpty());
        assertEquals(providerPath.toString(), findings.get(0).getFile());
        assertEquals("6", findings.get(0).getLine());
    }

    private void writeJavaFile(Path path, String content) throws IOException {
        Files.write(path, content.getBytes(StandardCharsets.UTF_8));
    }
}
