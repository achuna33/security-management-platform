package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-241 部署复测发现：Token 用量「按日趋势」与汇总的口径要一致——
 * 汇总统计窗口内的全部调用，按日合计也应等于它（此前首日凌晨的调用会在趋势里丢失）。
 */
class TokenUsageControllerDailySumTest {

    @Test
    void dailyTrendAddsUpToTheSummaryIncludingEarlyMorningCalls() {
        AgentConversationLogRepository repository = mock(AgentConversationLogRepository.class);
        ProjectRepository projectRepository = mock(ProjectRepository.class);
        TokenUsageController controller = new TokenUsageController(repository, projectRepository);

        LocalDateTime todayStart = LocalDate.now().atStartOfDay();
        List<Object[]> usage = Arrays.asList(
                // 今天 0～10 点的两次调用：按 UTC 日会落到昨天甚至掉出窗口
                new Object[]{todayStart.plusMinutes(10), 100L, 20L},
                new Object[]{todayStart.plusHours(7), 50L, 5L},
                // 昨天 23 点的一次调用
                new Object[]{todayStart.minusHours(1), 30L, 3L});
        when(repository.aggregateTokenUsageByScene(any(), any())).thenReturn(Arrays.<Object[]>asList(
                new Object[]{"audit", 3L, 180L, 28L, 900L}));
        when(repository.listAssistantUsage(any(), any())).thenReturn(usage);

        ResponseEntity<Map<String, Object>> response = controller.getTokenUsage(30);

        Map<String, Object> body = response.getBody();
        long summaryCalls = ((Number) ((Map<?, ?>) body.get("summary")).get("llmCalls")).longValue();
        long dailyCalls = 0;
        long todayCalls = 0;
        String today = todayStart.toLocalDate().toString();
        String yesterday = todayStart.minusDays(1).toLocalDate().toString();
        long yesterdayCalls = 0;
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> daily = (List<Map<String, Object>>) body.get("daily");
        for (Map<String, Object> day : daily) {
            long calls = ((Number) day.get("llmCalls")).longValue();
            dailyCalls += calls;
            if (today.equals(day.get("date"))) {
                todayCalls = calls;
            }
            if (yesterday.equals(day.get("date"))) {
                yesterdayCalls = calls;
            }
        }

        assertEquals(summaryCalls, dailyCalls, "按日合计应等于汇总");
        assertEquals(3L, dailyCalls);
        assertEquals(2L, todayCalls, "今天 0～8 点的调用记在今天");
        assertEquals(1L, yesterdayCalls, "昨天 23 点的调用记在昨天");
    }
}
