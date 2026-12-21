package com.codeaudit.code_audit_backend.finding;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 台账 AI 结论是否「可能过期」：早于最近一次报出的任务，且不是同一个代码包。 */
class FindingConclusionStalenessTest {

    @Test
    void sameArtifactIsNotStaleEvenWhenTheLastSeenTaskIsNewer() {
        // 现网 #162692：PHP 任务 733 审的，Node 扇出任务 734 又报了一次，两个任务扫的是同一个包
        Map<Long, String> same = hashes(733L, "1163c106", 734L, "1163c106");
        assertEquals(Boolean.FALSE, FindingConclusionStaleness.evaluate(733L, 734L, same));
    }

    @Test
    void differentArtifactIsStale() {
        Map<Long, String> changed = hashes(488L, "aaa", 500L, "bbb");
        assertEquals(Boolean.TRUE, FindingConclusionStaleness.evaluate(488L, 500L, changed));
    }

    @Test
    void conclusionBasedOnANewerOrSameTaskIsNeverStale() {
        Map<Long, String> changed = hashes(500L, "aaa", 488L, "bbb");
        assertEquals(Boolean.FALSE, FindingConclusionStaleness.evaluate(500L, 488L, changed));
        assertEquals(Boolean.FALSE, FindingConclusionStaleness.evaluate(500L, 500L, changed));
    }

    @Test
    void unknownTaskIdMeansUnknownNotFalse() {
        assertNull(FindingConclusionStaleness.evaluate(null, 500L, hashes(500L, "bbb")));
        assertNull(FindingConclusionStaleness.evaluate(488L, null, hashes(488L, "aaa")));
        assertNull(FindingConclusionStaleness.evaluate(null, null, new HashMap<Long, String>()));
    }

    @Test
    void fallsBackToTaskIdsWhenEitherArtifactIsUnknown() {
        // 取不到包哈希（老任务、空串、null 表）时不豁免，与旧规则一致
        assertTrue(FindingConclusionStaleness.evaluate(488L, 500L, hashes(488L, "aaa")));
        assertTrue(FindingConclusionStaleness.evaluate(488L, 500L, hashes(500L, "aaa")));
        assertTrue(FindingConclusionStaleness.evaluate(488L, 500L, hashes(488L, " ", 500L, "")));
        assertTrue(FindingConclusionStaleness.evaluate(488L, 500L, null));
        assertFalse(FindingConclusionStaleness.evaluate(500L, 488L, null));
    }

    @Test
    void artifactHashIsComparedTrimmed() {
        assertEquals(Boolean.FALSE, FindingConclusionStaleness.evaluate(488L, 500L, hashes(488L, " aaa ", 500L, "aaa")));
    }

    private static Map<Long, String> hashes(Long taskA, String hashA, Long taskB, String hashB) {
        Map<Long, String> hashes = new HashMap<Long, String>();
        hashes.put(taskA, hashA);
        hashes.put(taskB, hashB);
        return hashes;
    }

    private static Map<Long, String> hashes(Long task, String hash) {
        Map<Long, String> hashes = new HashMap<Long, String>();
        hashes.put(task, hash);
        return hashes;
    }
}
