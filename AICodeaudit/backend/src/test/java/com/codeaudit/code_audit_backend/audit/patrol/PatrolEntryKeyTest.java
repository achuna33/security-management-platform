package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 巡检入口身份键（工作台整改第 27 条）：逻辑键 + 文件路径。PHP 的逻辑键是「类名@方法」，不同模块里的同名入口
 * 共用一个键，续跑 / 增量跳过 / 覆盖记账按键比对时必须把文件也带上。
 */
class PatrolEntryKeyTest {

    @Test
    void 身份键是逻辑键加分隔符加文件路径() {
        assertEquals("Order@Delete|api/controller/Order.php",
                PatrolEntryKey.of("Order@Delete", "api/controller/Order.php"));
    }

    @Test
    void 文件路径两侧空白去掉_反斜杠统一成正斜杠() {
        assertEquals("Order@Delete|api/controller/Order.php",
                PatrolEntryKey.of("Order@Delete", " api\\controller\\Order.php "));
    }

    @Test
    void 没有文件路径时退回逻辑键本身() {
        assertEquals("Order@Delete", PatrolEntryKey.of("Order@Delete", null));
        assertEquals("Order@Delete", PatrolEntryKey.of("Order@Delete", "   "));
    }

    @Test
    void 逻辑键为空时没有身份键() {
        assertNull(PatrolEntryKey.of(null, "api/controller/Order.php"));
        assertNull(PatrolEntryKey.of(null, null));
    }

    @Test
    void 入口清单和结果行带着同样的逻辑键与文件_算出同一个键() {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("Order@Delete");
        entry.setFilePath("api/controller/Order.php");
        EntryPatrolResult row = new EntryPatrolResult();
        row.setLogicalId("Order@Delete");
        row.setFilePath("api/controller/Order.php");

        assertEquals(PatrolEntryKey.of(entry), PatrolEntryKey.of(row));
        assertEquals("Order@Delete|api/controller/Order.php", PatrolEntryKey.of(entry));
    }

    @Test
    void 同名的两个入口因为文件不同_键也不同() {
        assertNotEquals(PatrolEntryKey.of("Order@Delete", "admin/controller/Order.php"),
                PatrolEntryKey.of("Order@Delete", "api/controller/Order.php"));
    }
}
