package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * S6/TODO-074 + S7/TODO-075：INCREMENTAL_DIFF 源——从增量扫描的变更文件列表
 * 构建 DIFF_ONLY 深度档计划单元。
 * <p>
 * 数据来源：上次全量扫描后新增/修改的文件（变更文件清单由增量扫描引擎产出，
 * 此处从传入的 diffFiles 列表消费——编排器在批启动时从增量扫描结果获取）。
 */
@Slf4j
@Service
public class IncrementalDiffSource {

    /**
     * @param diffFiles 变更文件相对路径列表（null/空返回空——增量未启用时等价现状）
     * @param maxUnits 护栏
     */
    public List<AuditPlanUnit> build(List<String> diffFiles, int maxUnits) {
        List<AuditPlanUnit> units = new ArrayList<AuditPlanUnit>();
        if (diffFiles == null || diffFiles.isEmpty()) {
            return units;
        }
        int count = 0;
        for (String file : diffFiles) {
            if (file == null || file.trim().isEmpty() || count >= maxUnits) {
                continue;
            }
            List<String> evidence = new ArrayList<String>();
            evidence.add("diff:file=" + file.trim());
            units.add(AuditPlanUnit.of(file.trim(), AuditPlanOrigin.INCREMENTAL_DIFF,
                    0.5, evidence)); // 默认 0.5：变更即值得看但不压过 SAST finding
            count++;
        }
        log.info("INCREMENTAL_DIFF 源构建完成 diffFiles={} units={}", diffFiles.size(), units.size());
        return units;
    }
}
