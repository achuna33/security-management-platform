package com.audit.service;

import com.audit.dto.DataClassificationKnowledgeDto;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DataClassificationKnowledgeServiceTest {

    @Test
    void loadsMergedWorkbookRows() throws Exception {
        DataClassificationKnowledgeService service = new DataClassificationKnowledgeService();

        List<DataClassificationKnowledgeDto> entries = service.getEntries();

        assertFalse(entries.isEmpty());
        DataClassificationKnowledgeDto first = entries.get(0);
        assertEquals(Integer.valueOf(5), first.getRowNumber());
        assertEquals("客户", first.getFirstCategory());
        assertEquals("个人", first.getSecondCategory());
        assertEquals("个人自然信息", first.getThirdCategory());
        assertEquals("个人基本概况信息", first.getFourthCategory());
        assertEquals("3", first.getSecurityLevel());
        assertTrue(first.getContent().contains("个人姓名"));

        assertTrue(entries.size() > 200);
    }
}
