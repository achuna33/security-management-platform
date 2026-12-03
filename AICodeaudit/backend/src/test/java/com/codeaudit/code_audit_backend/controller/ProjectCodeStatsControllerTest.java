package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.export.report.ProjectCodeStatsQueryService;
import com.codeaudit.code_audit_backend.export.report.ProjectCodeStatsQueryService.CodeStatsView;
import com.codeaudit.code_audit_backend.export.report.ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 项目代码规模查询接口 GET /api/projects/{projectId}/code-stats（增量接口，不改既有接口）：
 * 成功 200 + 统计视图；「项目 / 任务不存在」404 + {success:false, message}；其它异常 500 + 同结构。
 */
@ExtendWith(MockitoExtension.class)
class ProjectCodeStatsControllerTest {

    private static final String PATH = "/api/projects/7/code-stats";
    private static final Long PROJECT_ID = 7L;

    @Mock
    private ProjectCodeStatsQueryService queryService;

    private MockMvc mockMvc;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ProjectCodeStatsController(queryService)).build();
    }

    @Test
    void getCodeStats_returns200WithStatsFields() throws Exception {
        when(queryService.measure(PROJECT_ID, 300L)).thenReturn(new CodeStatsView(
                true, null, "java", "uuid-300", 12L, 345L, 280L, false));

        MvcResult result = mockMvc.perform(get(PATH).param("taskId", "300"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andReturn();

        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        // 字段固定：前端按此契约取数，不多不少
        Set<String> fields = new HashSet<String>();
        Iterator<String> names = body.fieldNames();
        while (names.hasNext()) {
            fields.add(names.next());
        }
        assertEquals(new HashSet<String>(Arrays.asList("available", "reason", "language", "fileUuid",
                "sourceFiles", "totalLines", "nonBlankLines", "truncated")), fields);
        assertTrue(body.get("available").isBoolean());
        assertTrue(body.get("available").booleanValue());
        assertTrue(body.get("reason").isNull());
        assertEquals("java", body.get("language").textValue());
        assertEquals("uuid-300", body.get("fileUuid").textValue());
        assertEquals(12L, body.get("sourceFiles").longValue());
        assertEquals(345L, body.get("totalLines").longValue());
        assertEquals(280L, body.get("nonBlankLines").longValue());
        assertTrue(body.get("truncated").isBoolean());
        assertFalse(body.get("truncated").booleanValue());
    }

    @Test
    void getCodeStats_passesNullTaskIdWhenNotRequested() throws Exception {
        when(queryService.measure(PROJECT_ID, null)).thenReturn(new CodeStatsView(
                false, "未找到项目代码包", "java", null, 0L, 0L, 0L, false));

        mockMvc.perform(get(PATH))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.available").value(false))
                .andExpect(jsonPath("$.reason").value("未找到项目代码包"));

        verify(queryService).measure(PROJECT_ID, null);
    }

    @Test
    void getCodeStats_returns404JsonBodyWhenProjectOrTaskMissing() throws Exception {
        when(queryService.measure(PROJECT_ID, 999L))
                .thenThrow(new ProjectCodeStatsNotFoundException("任务不存在或不属于该项目"));

        mockMvc.perform(get(PATH).param("taskId", "999"))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").value("任务不存在或不属于该项目"));
    }

    @Test
    void getCodeStats_returns500JsonBodyWhenQueryFails() throws Exception {
        when(queryService.measure(PROJECT_ID, null)).thenThrow(new IllegalStateException("boom"));

        mockMvc.perform(get(PATH))
                .andExpect(status().isInternalServerError())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").isString());
    }
}
