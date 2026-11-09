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

    @TempDir
    Path tempDir;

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

        assertEquals(1, flows.size(), "读操作与无状态迁移的写操作不构成流程");
        EntryFlowExtractor.FlowUnit flow = flows.get(0);
        assertEquals("orders", flow.resource);
        assertEquals("flow:orders", flow.logicalId);
        assertEquals(2, flow.steps.size());

        EntryFlowExtractor.FlowStep pay = flow.steps.get(0);
        assertTrue(pay.hasPrecheck, "pay 有 getStatus 前置比对");
        assertFalse(pay.nonAtomic, "有前置校验的步骤不算非原子候选");
        EntryFlowExtractor.FlowStep ship = flow.steps.get(1);
        assertFalse(ship.hasPrecheck, "ship 直接 setStatus 无前置校验——跳步候选");
        assertTrue(ship.transitionExpr.contains("SHIPPED"));

        assertTrue(flow.hasSkipStepSignal(), "跳步信号：ship 无前置状态校验");
        assertTrue(flow.hasNonAtomicSignal(), "非原子信号：ship 读-判-写且文件无锁原语");
    }

    @Test
    void 事务注解在场_非原子信号不触发() throws Exception {
        ProjectArchiveSession session = openSession("src/WalletController.java", SAFE_CONTROLLER);
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        entries.add(entry("lid-deduct", "src/WalletController.java", "deduct", 6, "/wallet/deduct", "POST", "WalletController"));

        List<EntryFlowExtractor.FlowUnit> flows = EntryFlowExtractor.extract(session, entries);
        session.close();

        assertEquals(1, flows.size());
        assertFalse(flows.get(0).hasNonAtomicSignal(), "@Transactional 在场 demote 非原子信号");
        assertFalse(flows.get(0).hasSkipStepSignal(), "deduct 有前置校验——无跳步信号");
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
