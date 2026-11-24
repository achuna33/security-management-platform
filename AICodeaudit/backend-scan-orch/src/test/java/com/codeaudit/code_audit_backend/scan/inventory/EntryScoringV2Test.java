package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-227 / W1 入口打分修正（开关 {@code ai.audit.entry-patrol.scoring-v2-enabled}）。
 *
 * <p>背景：基线项目 145 个入口里 38 个 GET 入口因得分低于默认门槛 3 从未进入巡检，其中 9 例是
 * 金标准漏洞。"外部标识"只认形参名以 id/uid 结尾，路径变量 {@code ticket}、请求参数 {@code key}
 * 都不算；读取类入口与运维、审核类路由没有任何加权。</p>
 *
 * <p>开关关闭时走原口径，行为不变（本类每个用例同时断言两套口径）。</p>
 */
class EntryScoringV2Test {

    private static final String IMPORTS = "import org.springframework.web.bind.annotation.*;\n";

    private static EntryRecord first(List<EntryRecord> records, String method) {
        for (EntryRecord record : records) {
            if (method.equals(record.getMethodName())) {
                return record;
            }
        }
        return null;
    }

    @Test
    void 路径变量不论命名一律计为外部标识_默认口径不变() {
        String source = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/member/moment/share\")\n"
                + "public class MomentShareController {\n"
                + "    @GetMapping(\"/{ticket}/view\")\n"
                + "    public String view(@PathVariable(\"ticket\") String ticket) { return \"\"; }\n"
                + "}\n";

        EntryRecord v2 = first(AnnotationRouteEntryExtractor.extract(source, "MomentShareController.java", true), "view");
        EntryRecord v1 = first(AnnotationRouteEntryExtractor.extract(source, "MomentShareController.java"), "view");

        assertTrue(v2.getParamProfile().isTakesExternalId());
        assertEquals(4, v2.getPriorityScore(), "1 + 外部标识 3");
        assertFalse(v1.getParamProfile().isTakesExternalId(), "开关关闭保持原口径");
        assertEquals(1, v1.getPriorityScore());
    }

    @Test
    void 外部标识命名扩到单号与密钥_仅限Web绑定形参() {
        String bound = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/resource\")\n"
                + "public class FileController {\n"
                + "    @GetMapping(\"/file/download\")\n"
                + "    public String download(@RequestParam(\"key\") String fileKey,\n"
                + "            @RequestParam(\"orderNo\") String orderNo) { return \"\"; }\n"
                + "}\n";
        String unbound = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/resource\")\n"
                + "public class FileController {\n"
                + "    @GetMapping(\"/file/download\")\n"
                + "    public String download(OrderQuery query) { return \"\"; }\n"
                + "}\n";

        EntryRecord v2 = first(AnnotationRouteEntryExtractor.extract(bound, "FileController.java", true), "download");
        EntryRecord v1 = first(AnnotationRouteEntryExtractor.extract(bound, "FileController.java"), "download");
        assertTrue(v2.getParamProfile().isTakesExternalId(), "key / orderNo 都是外部标识");
        assertEquals(6, v2.getPriorityScore(), "1 + 外部标识 3 + 读取类 2（download）");
        assertFalse(v1.getParamProfile().isTakesExternalId(), "原口径不认这两个名字");

        EntryRecord objectBound = first(
                AnnotationRouteEntryExtractor.extract(unbound, "FileController.java", true), "download");
        assertFalse(objectBound.getParamProfile().isTakesExternalId(), "无 Web 绑定注解的形参不枚举参数名，不计");
        assertEquals(3, objectBound.getPriorityScore(), "只剩读取类 2（download）");
    }

    @Test
    void 读取类入口_仅GET且方法名或路由含导出列表检索等语义时加权() {
        String export = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/v2/orders\")\n"
                + "public class OrderExportControllerV2 {\n"
                + "    @GetMapping(\"/export/batch\")\n"
                + "    public String exportBatch(@RequestParam(defaultValue = \"1\") int page) { return \"\"; }\n"
                + "    @PostMapping(\"/export/batch\")\n"
                + "    public String exportBatchAsync(@RequestParam(defaultValue = \"1\") int page) { return \"\"; }\n"
                + "}\n";
        String list = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/order/cart\")\n"
                + "public class CartController {\n"
                + "    @GetMapping(\"/list\")\n"
                + "    public String list() { return \"\"; }\n"
                + "    @GetMapping(\"/summary\")\n"
                + "    public String summary() { return \"\"; }\n"
                + "}\n";

        EntryRecord v2Export = first(AnnotationRouteEntryExtractor.extract(export, "OrderExportControllerV2.java", true), "exportBatch");
        assertTrue(v2Export.getParamProfile().isDataScopeRead());
        assertEquals(3, v2Export.getPriorityScore(), "1 + 读取类 2");
        EntryRecord v2ExportAsync = first(AnnotationRouteEntryExtractor.extract(export, "OrderExportControllerV2.java", true), "exportBatchAsync");
        assertFalse(v2ExportAsync.getParamProfile().isDataScopeRead(), "写请求不是读取类入口");
        assertEquals(3, v2ExportAsync.getPriorityScore(), "写请求仍按写操作计分");

        EntryRecord v2List = first(AnnotationRouteEntryExtractor.extract(list, "CartController.java", true), "list");
        assertEquals(3, v2List.getPriorityScore());
        assertTrue(v2List.getParamProfile().isDataScopeRead());
        assertEquals(1, first(AnnotationRouteEntryExtractor.extract(list, "CartController.java", true), "summary").getPriorityScore(),
                "无读取语义的 GET 不加权");

        EntryRecord v1Export = first(AnnotationRouteEntryExtractor.extract(export, "OrderExportControllerV2.java"), "exportBatch");
        assertFalse(v1Export.getParamProfile().isDataScopeRead(), "开关关闭保持原口径");
        assertEquals(1, v1Export.getPriorityScore());
    }

    @Test
    void 管理面信号补运维与审核语义_按词元匹配不误伤子串() {
        String ops = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/ops\")\n"
                + "public class OpsController {\n"
                + "    @GetMapping(\"/cache\")\n"
                + "    public String cache() { return \"\"; }\n"
                + "    @GetMapping(\"/report/intranet\")\n"
                + "    public String intranetReport(jakarta.servlet.http.HttpServletRequest request) { return \"\"; }\n"
                + "}\n";
        String moderation = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/product/moderation\")\n"
                + "public class ProductModerationController {\n"
                + "    @GetMapping(\"/pending\")\n"
                + "    public String pending() { return \"\"; }\n"
                + "}\n";
        String shops = IMPORTS + "@RestController\n"
                + "@RequestMapping(\"/api/shops\")\n"
                + "public class ShopController {\n"
                + "    @GetMapping(\"/{id}/options\")\n"
                + "    public String options(@PathVariable(\"id\") Long id) { return \"\"; }\n"
                + "    @GetMapping(\"/preview\")\n"
                + "    public String preview() { return \"\"; }\n"
                + "}\n";

        EntryRecord cache = first(AnnotationRouteEntryExtractor.extract(ops, "OpsController.java", true), "cache");
        assertTrue(cache.getParamProfile().isAdminFlavored(), "运维语义路由段 ops");
        assertEquals(5, cache.getPriorityScore());
        assertTrue(first(AnnotationRouteEntryExtractor.extract(moderation, "ProductModerationController.java", true), "pending")
                .getParamProfile().isAdminFlavored(), "审核语义路由段 moderation");
        assertEquals(1, first(AnnotationRouteEntryExtractor.extract(ops, "OpsController.java"), "cache").getPriorityScore(),
                "开关关闭保持原口径");

        EntryRecord options = first(AnnotationRouteEntryExtractor.extract(shops, "ShopController.java", true), "options");
        assertFalse(options.getParamProfile().isAdminFlavored(), "shops 不是 ops");
        assertEquals(4, options.getPriorityScore(), "路径变量按外部标识计分");
        assertFalse(first(AnnotationRouteEntryExtractor.extract(shops, "ShopController.java", true), "preview")
                .getParamProfile().isAdminFlavored(), "preview 不是 review");
    }
}
