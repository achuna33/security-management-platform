package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-G（TODO-219）：业务流提取器回归（真实 zip 夹具——跳步/非原子信号与保守剔除）。
 */
class EntryFlowExtractorTest {
    @Test
    void sharedDataOperationsAreIncludedWithoutSettersAndUnrelatedApiResourcesStaySeparate() throws Exception {
        String source = "class Operations {\n"
                + " void first() { orderDao.updateAmount(1); }\n"
                + " void second() { orderDao.findById(1); }\n"
                + " void third() { userDao.deleteById(1); }\n"
                + "}\n";
        try (ProjectArchiveSession session = openSession("Operations.java", source)) {
            List<EntryRecord> entries = new ArrayList<EntryRecord>();
            entries.add(entry("one", "Operations.java", "first", 2, "/api/orders", "POST", "Operations"));
            entries.add(entry("two", "Operations.java", "second", 3, "/public/orders", "GET", "Operations"));
            entries.add(entry("three", "Operations.java", "third", 4, "/api/users", "POST", "Operations"));
            List<EntryFlowExtractor.FlowUnit> flows = EntryFlowExtractor.extract(session, entries);
            assertEquals(2, flows.size());
            EntryFlowExtractor.FlowUnit orders = flows.stream().filter(flow -> flow.resource.endsWith("#orderDao")).findFirst().get();
            assertEquals(2, orders.steps.size());
            assertTrue(orders.steps.stream().anyMatch(step -> "GET".equals(step.entry.getHttpMethod())));
            assertTrue(flows.stream().filter(flow -> flow.resource.endsWith("#userDao")).findFirst().get().steps.size() == 1);
        }
    }

    @Test
    void nonJavaSqlResourceIsObservedWithExplicitPartialBodyDebt() throws Exception {
        String source = "def debit(db, identity):\n    db.execute(\"UPDATE wallet SET balance=balance-1 WHERE id=?\", identity)\n";
        try (ProjectArchiveSession session = openSession("wallet.py", source)) {
            EntryRecord entry = entry("python-debit", "wallet.py", "debit", 1, "/api/debit", "POST", "wallet");
            EntryFlowExtractor.Extraction result = EntryFlowExtractor.extractWithDebts(session,
                    java.util.Collections.singletonList(entry));
            EntryFlowExtractor.FlowUnit wallet = result.flows.stream()
                    .filter(flow -> "sql:wallet".equals(flow.resource)).findFirst().get();
            assertTrue(wallet.steps.get(0).debts.contains("STEP_BODY_PARTIAL"));
            assertEquals("CANDIDATE_SHARED_RESOURCE_NOT_PROVEN_SEQUENCE", wallet.relationship);
        }
    }

    @Test
    void overTwelveOperationsAreShardedWithCrossShardDebtInsteadOfDropped() throws Exception {
        StringBuilder source = new StringBuilder("class Many {\n");
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        for (int index = 0; index < 13; index++) {
            String method = "action" + index;
            source.append("void ").append(method).append("() { orderDao.updateAmount(1); }\n");
            entries.add(entry("entry-" + index, "Many.java", method, index + 2,
                    "/operations/" + index, "POST", "Many"));
        }
        source.append("}\n");
        try (ProjectArchiveSession session = openSession("Many.java", source.toString())) {
            EntryFlowExtractor.Extraction result = EntryFlowExtractor.extractWithDebts(session, entries);
            assertEquals(2, result.flows.size());
            assertEquals(12, result.flows.get(0).steps.size());
            assertEquals(1, result.flows.get(1).steps.size());
            assertTrue(result.flows.get(0).debts.contains("FLOW_CROSS_SHARD_RELATIONSHIPS:13"));
        }
    }

    @TempDir
    Path tempDir;

    @Test
    void actualSourceStepsSurviveEmptyLexicalFactsAndFiftyResourceLimit() throws Exception {
        StringBuilder source = new StringBuilder("class Operations {\nvoid empty() { int number=1; }\n");
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("empty", "Operations.java", "empty", 2, "/empty", "GET", "Operations"));
        for (int index = 0; index < 60; index++) {
            source.append("void read").append(index).append("() { repository").append(index).append(".findById(1); }\n");
            entries.add(entry("read-" + index, "Operations.java", "read" + index, index + 3, "/read/" + index, "GET", "Operations"));
        }
        source.append("}\n");
        try (ProjectArchiveSession session = openSession("Operations.java", source.toString())) {
            EntryFlowExtractor.Extraction result = EntryFlowExtractor.extractWithDebts(session, entries);
            assertEquals(61, result.sourceSteps.size()); assertEquals(50, result.flows.size());
            assertEquals("empty", result.sourceSteps.get(0).entry.getMethodName()); assertTrue(result.sourceSteps.get(0).facts.isEmpty());
            assertTrue(result.debts.stream().anyMatch(reason -> reason.startsWith("NO_RESOURCE_FACTS_OBSERVED:")));
            assertTrue(result.debts.stream().anyMatch(reason -> reason.startsWith("FLOW_RESOURCE_LIMIT:")));
        }
    }

    @Test
    void sourceStepBudgetReportsOmittedEntriesWithoutChangingLegacyFlowLimit() throws Exception {
        try (ProjectArchiveSession session = openSession("Operations.java", "class Operations { void empty() { int number=1; } }")) {
            EntryRecord entry = entry("empty", "Operations.java", "empty", 1, "/empty", "GET", "Operations");
            EntryFlowExtractor.Extraction result = EntryFlowExtractor.extractWithDebts(session, java.util.Collections.nCopies(4097, entry));
            assertEquals(4096, result.sourceSteps.size()); assertTrue(result.flows.isEmpty());
            assertEquals(1, result.debts.stream().filter(reason -> reason.startsWith("FLOW_SOURCE_STEP_LIMIT:")).count());
        }
    }

    private static final String ORDER_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "@RequestMapping(\"/orders\")\n"
            + "public class OrderController {\n"
            + "  @PostMapping(\"/{id}/pay\")\n"
            + "  public String pay(Long id) {\n"
            + "    Order o = orderDao.findById(id);\n"
            + "    if (o.getStatus() == OrderStatus.NEW) {\n"
            + "      o.setStatus(OrderStatus.PAID);\n"
            + "    }\n"
            + "    return \"ok\";\n"
            + "  }\n"
            + "  @PostMapping(\"/{id}/ship\")\n"
            + "  public String ship(Long id) {\n"
            + "    Order o = orderDao.findById(id);\n"
            + "    o.setStatus(OrderStatus.SHIPPED);\n"
            + "    return \"ok\";\n"
            + "  }\n"
            + "  @GetMapping(\"/{id}\")\n"
            + "  public String get(Long id) {\n"
            + "    return \"o\";\n"
            + "  }\n"
            + "}\n";

    private static final String SAFE_CONTROLLER =
            "package demo;\n"
            + "@RestController\n"
            + "@Transactional\n"
            + "public class WalletController {\n"
            + "  @PostMapping(\"/wallet/deduct\")\n"
            + "  public String deduct(Long id) {\n"
            + "    Wallet w = walletDao.findById(id);\n"
            + "    if (w.getStatus() == WalletStatus.ACTIVE) {\n"
            + "      w.setStatus(WalletStatus.DEDUCTED);\n"
            + "    }\n"
            + "    return \"ok\";\n"
            + "  }\n"
            + "}\n";

    private ProjectArchiveSession openSession(String fileName, String source) throws Exception {
        Path zipPath = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipPath), StandardCharsets.UTF_8)) {
            zos.putNextEntry(new ZipEntry(fileName));
            zos.write(source.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        ProjectArchiveSession session = ProjectArchiveSession.open(
                tempDir.toString(), "artifact.zip", null);
        assertTrue(session.isZipReady());
        return session;
    }

    private static EntryRecord entry(String logicalId, String file, String method, int line,
                                     String route, String verb, String className) {
        EntryRecord record = new EntryRecord();
        record.setLogicalId(logicalId);
        record.setFilePath(file);
        record.setMethodName(method);
        record.setLine(line);
        record.setRoute(route);
        record.setHttpMethod(verb);
        record.setClassName(className);
        return record;
    }

    @Test
    void 按资源聚合_跳步与非原子信号正确() throws Exception {
        ProjectArchiveSession session = openSession("src/OrderController.java", ORDER_CONTROLLER);
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("lid-pay", "src/OrderController.java", "pay", 6, "/orders/{id}/pay", "POST", "OrderController"));
        entries.add(entry("lid-ship", "src/OrderController.java", "ship", 12, "/orders/{id}/ship", "POST", "OrderController"));
        entries.add(entry("lid-get", "src/OrderController.java", "get", 18, "/orders/{id}", "GET", "OrderController"));

        List<EntryFlowExtractor.FlowUnit> flows = EntryFlowExtractor.extract(session, entries);
        session.close();

        assertEquals(1, flows.size());
        EntryFlowExtractor.FlowUnit flow = flows.get(0);
        assertTrue(flow.resource.endsWith("#orderDao"));
        assertTrue(flow.logicalId.startsWith("flow:"));
        assertEquals(2, flow.steps.size());

        EntryFlowExtractor.FlowStep pay = flow.steps.get(0);
        assertTrue(pay.facts.stream().anyMatch(fact -> "OBSERVED_CONDITION".equals(fact.kind)));
        assertEquals("METHOD_COMPLETE", pay.extent);
        EntryFlowExtractor.FlowStep ship = flow.steps.get(1);
        assertTrue(ship.facts.stream().anyMatch(fact -> fact.text.contains("SHIPPED")));
        assertEquals("CANDIDATE_SHARED_RESOURCE_NOT_PROVEN_SEQUENCE", flow.relationship);
        assertTrue(flow.debts.contains("FLOW_RELATIONSHIP_AND_ORDER_UNRESOLVED"));
    }

    @Test
    void 事务注解在场_非原子信号不触发() throws Exception {
        ProjectArchiveSession session = openSession("src/WalletController.java", SAFE_CONTROLLER);
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("lid-deduct", "src/WalletController.java", "deduct", 6, "/wallet/deduct", "POST", "WalletController"));

        List<EntryFlowExtractor.FlowUnit> flows = EntryFlowExtractor.extract(session, entries);
        session.close();

        assertEquals(1, flows.size());
        assertTrue(flows.get(0).steps.get(0).debts.contains("RESOURCE_AND_POLICY_BINDING_REQUIRES_EVIDENCE"));
        assertTrue(flows.get(0).debts.contains("FLOW_RELATIONSHIP_AND_ORDER_UNRESOLVED"));
    }

    @Test
    void 无状态迁移的写面_不入清单() throws Exception {
        ProjectArchiveSession session = openSession("src/OrderController.java", ORDER_CONTROLLER);
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        // 仅读入口（get 无 setStatus）
        entries.add(entry("lid-get", "src/OrderController.java", "get", 18, "/orders/{id}", "GET", "OrderController"));

        List<EntryFlowExtractor.FlowUnit> flows = EntryFlowExtractor.extract(session, entries);
        session.close();

        assertTrue(flows.isEmpty(), "无状态迁移的资源不入业务流清单（保守起步）");
    }
}
