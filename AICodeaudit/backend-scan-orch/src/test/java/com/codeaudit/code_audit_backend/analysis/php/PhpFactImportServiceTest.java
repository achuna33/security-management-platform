package com.codeaudit.code_audit_backend.analysis.php;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * php-facts-v1 导入测试（M1.5）。
 */
class PhpFactImportServiceTest {

    private final PhpFactImportService service = new PhpFactImportService();

    @Test
    void importsSymbolsCallsAndFindings() {
        PhpFactsIndex index = service.importFacts(cannedFacts());
        assertEquals("php-facts-v1", index.getSchemaVersion());
        assertEquals("LARAVEL", index.getFramework());
        assertEquals(2, index.getPhpFileCount());

        // 只保留带 logicalId 的 method/function 符号（class 行被过滤）
        assertEquals(2, index.getCallableSymbols().size());
        assertEquals(2, index.getAllCalls().size());
        assertEquals(1, index.resolvedEdgeCount());
        assertEquals(1, index.getRoutes().size());
        assertEquals(1, index.getFindings().size());
        assertEquals(1, index.parseErrorCount());
        assertTrue(index.getResolvedCalls().get(0).get("calleeLogicalId")
                .equals("php:app/Repositories/UserRepository.php#findRaw"));
    }

    @Test
    void rejectsEmptyFacts() {
        assertThrows(IllegalArgumentException.class,
                () -> service.importFacts(new HashMap<String, Object>()));
        assertThrows(IllegalArgumentException.class,
                () -> service.importFacts(null));
    }

    @Test
    void rejectsFactsWithoutSchemaVersion() {
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("symbols", new ArrayList<Map<String, Object>>());
        assertThrows(IllegalArgumentException.class, () -> service.importFacts(facts));
    }

    static Map<String, Object> cannedFacts() {
        Map<String, Object> facts = new HashMap<String, Object>();
        facts.put("schemaVersion", "php-facts-v1");
        facts.put("project", projectRow());
        facts.put("symbols", Arrays.<Map<String, Object>>asList(
                symbol("class", "App\\Repositories\\UserRepository", null),
                symbol("method", "App\\Repositories\\UserRepository::findRaw",
                        "php:app/Repositories/UserRepository.php#findRaw"),
                symbol("function", "load_config", "php:app/helpers.php#load_config")));
        facts.put("calls", Arrays.<Map<String, Object>>asList(
                call("php:app/Http/Controllers/UserController.php#store",
                        "php:app/Repositories/UserRepository.php#findRaw"),
                call("php:app/Http/Controllers/UserController.php#store", null)));
        facts.put("routes", new ArrayList<Map<String, Object>>(Arrays.asList(
                routeRow("/users/{id}", "UserController@show"))));
        facts.put("findings", Arrays.<Map<String, Object>>asList(findingRow()));
        facts.put("parseErrors", new ArrayList<Map<String, Object>>(Arrays.asList(
                parseErrorRow("bad.php"))));
        return facts;
    }

    static Map<String, Object> projectRow() {
        Map<String, Object> project = new HashMap<String, Object>();
        project.put("language", "PHP");
        project.put("framework", "LARAVEL");
        project.put("phpFileCount", 2);
        return project;
    }

    private static Map<String, Object> symbol(String kind, String fqcn, String logicalId) {
        Map<String, Object> symbol = new HashMap<String, Object>();
        symbol.put("kind", kind);
        symbol.put("fqcn", fqcn);
        symbol.put("name", "findRaw");
        symbol.put("file", "app/Repositories/UserRepository.php");
        symbol.put("startLine", 12);
        symbol.put("endLine", 18);
        if (logicalId != null) {
            symbol.put("logicalId", logicalId);
        }
        return symbol;
    }

    private static Map<String, Object> call(String caller, String callee) {
        Map<String, Object> call = new HashMap<String, Object>();
        call.put("callerLogicalId", caller);
        call.put("calleeLogicalId", callee);
        call.put("kind", "static");
        call.put("line", 20);
        call.put("confidence", "MEDIUM");
        return call;
    }

    private static Map<String, Object> routeRow(String uri, String action) {
        Map<String, Object> route = new HashMap<String, Object>();
        route.put("uri", uri);
        route.put("action", action);
        route.put("framework", "LARAVEL");
        return route;
    }

    static Map<String, Object> findingRow() {
        Map<String, Object> finding = new HashMap<String, Object>();
        finding.put("ruleCode", "php-sql-injection-raw-query");
        finding.put("type", "SQL_INJECTION");
        finding.put("severity", "high");
        finding.put("verdict", "PROVEN");
        finding.put("confidence", 0.92);
        finding.put("file", "app/Repositories/UserRepository.php");
        finding.put("line", 16);
        finding.put("logicalId", "php:app/Repositories/UserRepository.php#findRaw");
        finding.put("methodName", "findRaw");
        finding.put("message", "用户输入未经有效净化进入 SQL 危险操作");
        finding.put("fix", "使用参数绑定");
        List<Map<String, Object>> trace = new ArrayList<Map<String, Object>>();
        Map<String, Object> source = new HashMap<String, Object>();
        source.put("kind", "source");
        source.put("file", "app/Http/Controllers/UserController.php");
        source.put("line", 14);
        source.put("expr", "$request->input('id')");
        source.put("logicalId", "php:app/Http/Controllers/UserController.php#store");
        trace.add(source);
        Map<String, Object> sink = new HashMap<String, Object>();
        sink.put("kind", "sink");
        sink.put("file", "app/Repositories/UserRepository.php");
        sink.put("line", 16);
        sink.put("expr", "DB::select($sql)");
        sink.put("logicalId", "php:app/Repositories/UserRepository.php#findRaw");
        trace.add(sink);
        finding.put("trace", trace);
        return finding;
    }

    private static Map<String, Object> parseErrorRow(String file) {
        Map<String, Object> error = new HashMap<String, Object>();
        error.put("file", file);
        error.put("line", 3);
        error.put("message", "Syntax error");
        return error;
    }
}
