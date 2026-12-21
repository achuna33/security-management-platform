package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * TODO-229 / W5（INV-P10）：同制品指纹下，已终态入口再次自动巡检时不调用模型。
 *
 * <p>背景：{@code resumeSkipLogicalIds} 恒返回空集——7 次重扫各触发一轮全量巡检，8 轮合计约
 * 2,859 万 token，结论还跨轮闪烁。跳过条件：上次已终态（确认 / 否决）且入口指纹未变；
 * 复核、失败、缓审、结论不可解析的入口一律重审。</p>
 */
class PatrolSkipAuditedTest {

    @Test
    void 入口指纹由源码内容与参数画像决定() {
        String baseline = PatrolSkipAudited.fingerprint("Orders.java#close#1", "class Orders { void close() {} }", "{\"p\":1}");
        assertEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1", "class Orders { void close() {} }", "{\"p\":1}"),
                "内容与画像都不变 → 指纹不变");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1",
                "class Orders { void close() { check(); } }", "{\"p\":1}"), "入口源码变了 → 重审");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#close#1",
                "class Orders { void close() {} }", "{\"p\":2}"), "参数画像变了 → 重审");
        assertNotEquals(baseline, PatrolSkipAudited.fingerprint("Orders.java#ship#2",
                "class Orders { void close() {} }", "{\"p\":1}"), "不同入口互不影响");
    }

    @Test
    void 同指纹下只跳过上次已终态且未变的入口() {
        Map<String, String> previous = new HashMap<String, String>();
        Map<String, String> current = new HashMap<String, String>();
        for (String id : Arrays.asList("A", "B", "C", "D")) {
            previous.put(id, "h(" + id + ")");
            current.put(id, "h(" + id + ")");
        }
        current.put("B", "h(B) changed");           // B 的入口文件变了
        current.put("E", "h(E)");                    // E 是新入口
        Set<String> terminal = new HashSet<String>(Arrays.asList("A", "B"));

        Set<String> skip = PatrolSkipAudited.decide(previous, current, terminal);

        assertEquals(Collections.singleton("A"), skip,
                "A 已终态且未变 → 跳过；B 已终态但变了 → 重审；C 未终态 → 重审");
    }

    @Test
    void 上一批次没有指纹记录时不跳过任何入口() {
        assertTrue(PatrolSkipAudited.decide(null, Collections.singletonMap("A", "h(A)"),
                Collections.singleton("A")).isEmpty(), "旧批次无指纹记录——不猜测，全部重审");
        assertTrue(PatrolSkipAudited.decide(Collections.<String, String>emptyMap(),
                Collections.singletonMap("A", "h(A)"), Collections.singleton("A")).isEmpty());
    }

    // ── 工作台整改第 27 条：指纹表与跳过决策按「逻辑键 + 文件路径」记，PHP 的同名入口各是各的 ──

    private static final String ADMIN_FILE = "admin/controller/Order.php";
    private static final String API_FILE = "api/controller/Order.php";
    private static final String ADMIN_KEY = "Order@Delete|" + ADMIN_FILE;
    private static final String API_KEY = "Order@Delete|" + API_FILE;

    private static EntryRecord entry(String logicalId, String filePath) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(logicalId);
        entry.setFilePath(filePath);
        return entry;
    }

    @Test
    void 同名入口分属两个文件_指纹表记两条互不顶掉() {
        ProjectArchiveSession session = org.mockito.Mockito.mock(ProjectArchiveSession.class);
        when(session.isZipReady()).thenReturn(true);
        when(session.readEntryText(eq(ADMIN_FILE), anyLong())).thenReturn("class Order { function delete() { /* admin */ } }");
        when(session.readEntryText(eq(API_FILE), anyLong())).thenReturn("class Order { function delete() { /* api */ } }");

        Map<String, String> fingerprints = PatrolSkipAudited.fingerprintAll(session, Arrays.asList(
                entry("Order@Delete", ADMIN_FILE), entry("Order@Delete", API_FILE)));

        assertEquals(new HashSet<String>(Arrays.asList(ADMIN_KEY, API_KEY)), fingerprints.keySet(),
                "改动前按逻辑键记，后写的 api 入口会把 admin 入口的指纹顶掉");
        assertNotEquals(fingerprints.get(ADMIN_KEY), fingerprints.get(API_KEY), "两个文件的入口源码不同，指纹也不同");
    }

    @Test
    void 跳过决策按身份键比对_同名另一个文件不被连带跳过() {
        Map<String, String> previous = new HashMap<String, String>();
        previous.put(ADMIN_KEY, "h(admin)");
        previous.put(API_KEY, "h(api)");
        Map<String, String> current = new HashMap<String, String>(previous);

        Set<String> skip = PatrolSkipAudited.decide(previous, current, Collections.singleton(ADMIN_KEY));

        assertEquals(Collections.singleton(ADMIN_KEY), skip, "只有 admin 那个入口上轮已终态；api 那个照常重审");
    }

    @Test
    void 改动前只按逻辑键记的指纹对不上新键_不跳过() {
        Map<String, String> previous = Collections.singletonMap("Order@Delete", "h(admin)");
        Map<String, String> current = Collections.singletonMap(ADMIN_KEY, "h(admin)");

        Set<String> skip = PatrolSkipAudited.decide(previous, current, Collections.singleton(ADMIN_KEY));

        assertTrue(skip.isEmpty(), "旧格式的指纹键对不上身份键：宁可多审一次，也不误跳过");
    }
}
