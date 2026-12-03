package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.UsageEvent;
import com.codeaudit.code_audit_backend.repository.UsageEventRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 最小埋点上报（TODO-240 B7）：格式校验、props 截断、写入失败不向客户端报错（恒 204）。
 */
@ExtendWith(MockitoExtension.class)
class UsageEventControllerTest {

    @Mock
    private UsageEventRepository usageEventRepository;

    private MockMvc mockMvc;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new UsageEventController(usageEventRepository)).build();
    }

    @Test
    void validEventIsAcceptedAndStored() throws Exception {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("type", "overview_open");
        body.put("projectId", 7L);
        body.put("taskId", 500L);
        body.put("findingId", 42L);
        Map<String, Object> props = new LinkedHashMap<String, Object>();
        props.put("source", "dashboard");
        body.put("props", props);

        mockMvc.perform(post("/api/usage-events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(body)))
                .andExpect(status().isNoContent());

        ArgumentCaptor<UsageEvent> captor = ArgumentCaptor.forClass(UsageEvent.class);
        verify(usageEventRepository).save(captor.capture());
        assertEquals("overview_open", captor.getValue().getEventType());
        assertEquals(Long.valueOf(7L), captor.getValue().getProjectId());
        assertEquals("{\"source\":\"dashboard\"}", captor.getValue().getPropsJson());
            }

    @Test
    void invalidTypeIsRejectedWith400() throws Exception {
        for (String bad : new String[]{"OverviewOpen", "1_overview", "overview open", "overview-open!", ""}) {
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("type", bad);
            mockMvc.perform(post("/api/usage-events")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(body)))
                    .andExpect(status().isBadRequest());
        }
        // 64 字符的合法类型可以通过；65 个字符不行
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("type", "a" + repeat("b", 63));
        mockMvc.perform(post("/api/usage-events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(edge)))
                .andExpect(status().isNoContent());
        Map<String, Object> tooLong = new LinkedHashMap<String, Object>();
        tooLong.put("type", repeat("a", 65));
        mockMvc.perform(post("/api/usage-events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(tooLong)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void oversizedPropsAreDroppedButTypeIsKept() throws Exception {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            big.append("很长的附加属性内容");
        }
        Map<String, Object> props = new LinkedHashMap<String, Object>();
        props.put("blob", big.toString());
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("type", "row_open");
        body.put("projectId", 7L);
        body.put("props", props);

        mockMvc.perform(post("/api/usage-events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(body)))
                .andExpect(status().isNoContent());

        ArgumentCaptor<UsageEvent> captor = ArgumentCaptor.forClass(UsageEvent.class);
        verify(usageEventRepository).save(captor.capture());
        assertNull(captor.getValue().getPropsJson(), "超过 4096 字符：props 整体丢弃");
        assertEquals("row_open", captor.getValue().getEventType(), "类型保留");
    }

    @Test
    void writeFailuresAreLoggedAndStillReturn204() throws Exception {
        when(usageEventRepository.save(any(UsageEvent.class))).thenThrow(new IllegalStateException("db down"));
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("type", "batch_action");
        mockMvc.perform(post("/api/usage-events")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(body)))
                // 写入失败只记日志，不向客户端报错
                .andExpect(status().isNoContent());
    }

    private static String repeat(String text, int times) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < times; i++) {
            builder.append(text);
        }
        return builder.toString();
    }
}
