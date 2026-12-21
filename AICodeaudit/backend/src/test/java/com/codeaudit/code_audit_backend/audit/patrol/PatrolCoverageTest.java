package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-227 / W1 巡检覆盖口径（INV-P5）：没巡检的入口要有数量、有原因、有清单。
 *
 * <p>背景：入口清单 145、实际巡检 107，38 个低于优先级门槛的入口直接 {@code continue}，不计入
 * skipped，摘要分母是选入数——漏斗显示"跳过 0"。覆盖声明必须可证伪：
 * 入口总数 = 本批已审 + 复用既有结论 + 未纳入（每条带原因与清单）。</p>
 */
class PatrolCoverageTest {

    private static EntryRecord entry(String logicalId, int score) {
        EntryRecord record = new EntryRecord();
        record.setLogicalId(logicalId);
        record.setPriorityScore(score);
        return record;
    }

    private static int excludedTotal(JSONObject coverage) {
        int total = 0;
        JSONArray excluded = coverage.getJSONArray("excluded");
        for (int i = 0; i < excluded.size(); i++) {
            total += excluded.getJSONObject(i).getIntValue("count");
        }
        return total;
    }

    @Test
    void 低于门槛的入口计入未纳入且有清单_总数恒等式成立() {
        List<EntryRecord> inventory = Arrays.asList(
                entry("Orders.java#close#1", 6), entry("Cart.java#list#2", 1),
                entry("Ops.java#cache#3", 1), entry("Refund.java#ticket#4", 4));

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 3, 200,
                Collections.<String>emptySet());
        JSONObject coverage = PatrolCoverage.toJson(selection, Collections.<String, String>emptyMap(), 0, 0);

        assertEquals(Arrays.asList("Orders.java#close#1", "Refund.java#ticket#4"), logicalIds(selection.getSelected()),
                "选入清单与原口径一致（门槛 3）");
        JSONArray excluded = coverage.getJSONArray("excluded");
        assertEquals(1, excluded.size());
        assertEquals("PRIORITY_FLOOR", excluded.getJSONObject(0).getString("reason"));
        assertEquals(Arrays.asList("Cart.java#list#2", "Ops.java#cache#3"),
                excluded.getJSONObject(0).getJSONArray("entries").toJavaList(String.class));
        assertEquals(4, coverage.getIntValue("inventoryTotal"));
        assertEquals(2, coverage.getIntValue("selected"));
        assertEquals(4, coverage.getIntValue("selected") + coverage.getIntValue("reused") + excludedTotal(coverage),
                "入口总数 = 已审 + 复用 + 未纳入");
        assertEquals("PARTIAL", coverage.getString("coverageState"), "存在未纳入入口时覆盖为部分");
    }

    @Test
    void 超出单批上限的入口计入上限排除() {
        List<EntryRecord> inventory = Arrays.asList(
                entry("a#1", 5), entry("b#2", 4), entry("c#3", 1), entry("d#4", 3), entry("e#5", 1));

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 3, 2, Collections.<String>emptySet());
        JSONObject coverage = PatrolCoverage.toJson(selection, Collections.<String, String>emptyMap(), 0, 0);

        assertEquals(Arrays.asList("a#1", "b#2"), logicalIds(selection.getSelected()), "上限 2 先到先得");
        Map<String, List<String>> byReason = new LinkedHashMap<String, List<String>>();
        for (int i = 0; i < coverage.getJSONArray("excluded").size(); i++) {
            JSONObject group = coverage.getJSONArray("excluded").getJSONObject(i);
            byReason.put(group.getString("reason"), group.getJSONArray("entries").toJavaList(String.class));
        }
        assertEquals(Arrays.asList("c#3", "e#5"), byReason.get("PRIORITY_FLOOR"));
        assertEquals(Collections.singletonList("d#4"), byReason.get("ENTRY_CAP"), "过门槛但排在上限之后");
        assertEquals(5, 2 + 0 + excludedTotal(coverage));
    }

    @Test
    void 已有终态结论的入口计入复用_已选但未审的入口按原因计入未纳入() {
        List<EntryRecord> inventory = Arrays.asList(entry("a#1", 5), entry("b#2", 5), entry("c#3", 5), entry("d#4", 5));
        Map<String, String> notAudited = new LinkedHashMap<String, String>();
        notAudited.put("c#3", PatrolCoverage.REASON_BUDGET_TOKENS);
        notAudited.put("d#4", PatrolCoverage.REASON_BUDGET_TOKENS);

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 1, 200,
                new java.util.HashSet<String>(Arrays.asList("d#4")));
        JSONObject coverage = PatrolCoverage.toJson(selection, notAudited, 0, 0);

        assertEquals(2, coverage.getIntValue("selected"), "a、b 实际送审；c 熔断未审");
        assertEquals(1, coverage.getIntValue("reused"), "d 已有终态结论，本批复用");
        JSONArray excluded = coverage.getJSONArray("excluded");
        assertEquals("BUDGET_TOKENS", excluded.getJSONObject(0).getString("reason"));
        assertEquals(Collections.singletonList("c#3"), excluded.getJSONObject(0).getJSONArray("entries").toJavaList(String.class));
        assertEquals(4, 2 + 1 + excludedTotal(coverage));
    }

    @Test
    void 无未纳入且无失败时覆盖为完整_有失败或缓审时为部分() {
        List<EntryRecord> allIn = Arrays.asList(entry("a#1", 5), entry("b#2", 4));

        JSONObject complete = PatrolCoverage.toJson(PatrolCoverage.select(allIn, 3, 200, Collections.<String>emptySet()),
                Collections.<String, String>emptyMap(), 0, 0);
        assertEquals("COMPLETE", complete.getString("coverageState"));

        JSONObject withFailure = PatrolCoverage.toJson(PatrolCoverage.select(allIn, 3, 200, Collections.<String>emptySet()),
                Collections.<String, String>emptyMap(), 1, 0);
        assertEquals("PARTIAL", withFailure.getString("coverageState"), "有入口失败时覆盖为部分");

        JSONObject deferred = PatrolCoverage.toJson(PatrolCoverage.select(allIn, 3, 200, Collections.<String>emptySet()),
                Collections.<String, String>emptyMap(), 0, 2);
        assertEquals("PARTIAL", deferred.getString("coverageState"), "有入口因配额缓审时覆盖为部分");
        assertEquals(2, deferred.getIntValue("deferred"));
    }

    // ── 工作台整改第 27 条：跳过集与「已选未审」记账按入口身份键（逻辑键 + 文件路径）比对 ──

    private static final String ADMIN_FILE = "admin/controller/Order.php";
    private static final String API_FILE = "api/controller/Order.php";

    private static EntryRecord phpEntry(String filePath) {
        EntryRecord record = entry("Order@Delete", 5);
        record.setFilePath(filePath);
        return record;
    }

    private static List<String> files(List<EntryRecord> records) {
        List<String> files = new ArrayList<String>();
        for (EntryRecord record : records) {
            files.add(record.getFilePath());
        }
        return files;
    }

    private static Map<String, List<String>> excludedByReason(JSONObject coverage) {
        Map<String, List<String>> byReason = new LinkedHashMap<String, List<String>>();
        for (int i = 0; i < coverage.getJSONArray("excluded").size(); i++) {
            JSONObject group = coverage.getJSONArray("excluded").getJSONObject(i);
            byReason.put(group.getString("reason"), group.getJSONArray("entries").toJavaList(String.class));
        }
        return byReason;
    }

    @Test
    void 跳过集按身份键匹配_同名另一个文件的入口照常选入() {
        List<EntryRecord> inventory = Arrays.asList(phpEntry(ADMIN_FILE), phpEntry(API_FILE));

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 3, 200,
                new java.util.HashSet<String>(Arrays.asList("Order@Delete|" + ADMIN_FILE)));
        JSONObject coverage = PatrolCoverage.toJson(selection, Collections.<String, String>emptyMap(), 0, 0);

        assertEquals(Collections.singletonList(API_FILE), files(selection.getSelected()),
                "只有 admin 文件里的那个入口已有终态结论；api 文件里的同名入口要审");
        assertEquals(1, coverage.getIntValue("reused"));
        assertEquals(1, coverage.getIntValue("selected"));
        assertEquals(2, 1 + 1 + excludedTotal(coverage));
    }

    @Test
    void 已选未审按身份键移出_同名的另一个入口仍算本批已审() {
        List<EntryRecord> inventory = Arrays.asList(phpEntry(ADMIN_FILE), phpEntry(API_FILE));
        Map<String, String> notAudited = new LinkedHashMap<String, String>();
        notAudited.put("Order@Delete|" + API_FILE, PatrolCoverage.REASON_BUDGET_TOKENS);

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 3, 200,
                Collections.<String>emptySet());
        JSONObject coverage = PatrolCoverage.toJson(selection, notAudited, 0, 0);

        assertEquals(2, coverage.getIntValue("dispatched"));
        assertEquals(1, coverage.getIntValue("selected"), "admin 那个入口审完了；只把没审的 api 那个移出去");
        assertEquals(Collections.singletonList("Order@Delete"),
                excludedByReason(coverage).get(PatrolCoverage.REASON_BUDGET_TOKENS));
        assertEquals(2, 1 + excludedTotal(coverage));
    }

    /** 结果行没有文件路径（改动前的行）时身份键只有逻辑键：退回原来的行为，两个同名入口一起算。 */
    @Test
    void 入口没有文件路径时身份键退回逻辑键_行为与原来一致() {
        List<EntryRecord> inventory = Arrays.asList(entry("Order@Delete", 5), entry("Order@Delete", 5));

        PatrolCoverage.Selection selection = PatrolCoverage.select(inventory, 3, 200,
                new java.util.HashSet<String>(Arrays.asList("Order@Delete")));

        assertTrue(selection.getSelected().isEmpty(), "没有文件可区分：两个同名入口都按已终态复用");
    }

    private static List<String> logicalIds(List<EntryRecord> records) {
        List<String> ids = new ArrayList<String>();
        for (EntryRecord record : records) {
            ids.add(record.getLogicalId());
        }
        assertTrue(ids.size() > 0);
        return ids;
    }
}
