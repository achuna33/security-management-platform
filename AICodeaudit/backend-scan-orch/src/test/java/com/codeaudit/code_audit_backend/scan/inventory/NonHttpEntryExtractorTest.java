package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-H（TODO-220）：非 HTTP 入口提取器回归（AST 形态）。
 */
class NonHttpEntryExtractorTest {

    private static final String MIXED_SOURCES =
            "package demo;\n"
            + "import org.apache.dubbo.config.annotation.Service;\n"
            + "public class OrderConsumer {\n"
            + "  @KafkaListener(topics = \"order-paid\")\n"
            + "  public void handleOrderPaid(String msg) {\n"
            + "    orderService.ship(msg);\n"
            + "  }\n"
            + "  public void plainHelper(String x) {\n"
            + "  }\n"
            + "  @Scheduled(fixedDelay = 5000)\n"
            + "  public void reconcilePayments() {\n"
            + "  }\n"
            + "}\n"
            + "@Service\n"
            + "class OrderRpcImpl implements OrderRpc {\n"
            + "  public Order getOrder(Long id) {\n"
            + "    return dao.find(id);\n"
            + "  }\n"
            + "}\n"
            + "public class QueryResolver implements GraphQLResolver<Order> {\n"
            + "  public User buyer(Order order) {\n"
            + "    return userDao.find(order.getBuyerId());\n"
            + "  }\n"
            + "}\n";

    /** Spring @Service（非 Dubbo import）不得误入 RPC。 */
    private static final String SPRING_SERVICE_ONLY =
            "package demo;\n"
            + "import org.springframework.stereotype.Service;\n"
            + "@Service\n"
            + "public class PlainService {\n"
            + "  public void doWork() {\n"
            + "  }\n"
            + "}\n";

    @Test
    void 四类非HTTP入口_正确提取并标记无会话上下文() {
        List<EntryRecord> entries = NonHttpEntryExtractor.extract(MIXED_SOURCES, "src/demo/All.java");

        assertEquals(4, entries.size(), "Kafka 消费 + 定时 + Dubbo RPC + GraphQL 各一，实际: " + entries);
        EntryRecord mq = findByMethod(entries, "handleOrderPaid");
        assertEquals(EntryRecord.EntryKind.MQ_LISTENER, mq.getEntryKind());
        assertEquals("mq-listener", mq.getFramework());
        assertTrue(mq.getParamProfile().isNoSessionContext());
        assertTrue(mq.getParamProfile().isWriteOperation(), "handle 前缀命令式写面");
        assertTrue(mq.getPriorityScore() >= 5, "无会话上下文加权后应高于普通读入口");
        assertTrue(mq.getLogicalId().contains("#handleOrderPaid#"));

        EntryRecord scheduled = findByMethod(entries, "reconcilePayments");
        assertEquals(EntryRecord.EntryKind.SCHEDULED_JOB, scheduled.getEntryKind());

        EntryRecord rpc = findByMethod(entries, "getOrder");
        assertEquals(EntryRecord.EntryKind.RPC_SERVICE, rpc.getEntryKind());
        assertEquals("dubbo", rpc.getFramework());

        EntryRecord gql = findByMethod(entries, "buyer");
        assertEquals(EntryRecord.EntryKind.GRAPHQL_RESOLVER, gql.getEntryKind());
    }

    @Test
    void Spring的Service注解_不误入RPC() {
        List<EntryRecord> entries = NonHttpEntryExtractor.extract(SPRING_SERVICE_ONLY, "src/demo/Plain.java");
        assertTrue(entries.isEmpty(), "import 门控防撞名——Spring @Service 不是入口");
    }

    @Test
    void 非公开与无形态方法_不提取() {
        String source =
                "public class C {\n"
                + "  private void hidden(String m) {\n"
                + "  }\n"
                + "  public void normal() {\n"
                + "  }\n"
                + "}\n";
        assertTrue(NonHttpEntryExtractor.extract(source, "src/C.java").isEmpty());
        assertTrue(NonHttpEntryExtractor.extract(null, "x").isEmpty());
    }

    private static EntryRecord findByMethod(List<EntryRecord> entries, String method) {
        for (EntryRecord entry : entries) {
            if (method.equals(entry.getMethodName())) {
                return entry;
            }
        }
        throw new AssertionError("未提取到方法 " + method + ": " + entries);
    }
}
