package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * 分批剥离历史 {@code result_summary.engineResult}，并补列表卡片 JSON。
 * 按 id 前进，禁止按 CHAR_LENGTH 全表排序。
 */
@Component
@Order(40)
@RequiredArgsConstructor
@Slf4j
public class ResultSummarySlimRunner implements ApplicationRunner {

    private static final int BATCH = 25;

    private final AuditTaskRepository auditTaskRepository;

    @Override
    public void run(ApplicationArguments args) {
        try {
            int stripped = stripEngineResultBatches();
            int cards = fillMissingCards();
            if (stripped > 0 || cards > 0) {
                log.info("result_summary slim finished strippedRows={} cardRows={}", stripped, cards);
            }
        } catch (Exception ex) {
            log.warn("Skip result_summary slim (non-MySQL JSON or schema not ready): {}", ex.getMessage());
        }
    }

    @Transactional
    int stripEngineResultBatches() {
        int total = 0;
        long lastId = 0L;
        while (true) {
            List<Long> ids = auditTaskRepository.findIdsWithEngineResultAfter(lastId, PageRequest.of(0, BATCH));
            if (ids == null || ids.isEmpty()) {
                return total;
            }
            total += auditTaskRepository.stripEngineResultByIds(ids);
            lastId = ids.get(ids.size() - 1);
            fillCardsForIds(ids);
        }
    }

    @Transactional
    int fillMissingCards() {
        int total = 0;
        long lastId = 0L;
        while (true) {
            List<Long> ids = auditTaskRepository.findIdsMissingSummaryCardAfter(lastId, PageRequest.of(0, BATCH));
            if (ids == null || ids.isEmpty()) {
                return total;
            }
            total += fillCardsForIds(ids);
            lastId = ids.get(ids.size() - 1);
        }
    }

    private int fillCardsForIds(List<Long> ids) {
        int updated = 0;
        List<AuditTask> tasks = new java.util.ArrayList<AuditTask>();
        for (AuditTask task : auditTaskRepository.findAllById(ids)) {
            String card = ResultSummaryJson.toCardJson(task.getResultSummary());
            if (card != null && !card.equals(task.getResultSummaryCard())) {
                task.setResultSummaryCard(card);
                tasks.add(task);
                updated++;
            }
        }
        if (!tasks.isEmpty()) {
            auditTaskRepository.saveAll(tasks);
        }
        return updated;
    }
}
