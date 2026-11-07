package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 入口巡检系统设置（2026-11-07 设计：巡检 Token 熔断阈值改为系统设置项）。
 *
 * <p>存储复用环境变量通道（env_variables 表，与 AI 模型配置同通道，不新建表）：
 * key = {@link #KEY_TOKEN_BUDGET_PER_JOB}，值为整数 token 数或空。</p>
 *
 * <p>语义（设计 §1）：空 / 0 = 不限量（永不熔断）；N &gt; 0 = 每任务累计 token
 * （in+out）达 N 即熔断收尾。未配置（无行/禁用/非法值）同按不限量处理。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EntryPatrolSettingsService {

    /** 巡检 Token 预算（每任务）——空 = 不限量。 */
    static final String KEY_TOKEN_BUDGET_PER_JOB = "ai.patrol.token-budget-per-job";

    private final EnvVariableRepository envRepo;

    /**
     * 解析当前生效的每任务 token 预算。
     *
     * @return null = 不限量；正数 = 熔断阈值
     */
    public Long resolveTokenBudgetPerJob() {
        return envRepo.findByVarName(KEY_TOKEN_BUDGET_PER_JOB)
                .filter(EnvVariable::isEnabled)
                .map(EnvVariable::getVarValue)
                .map(EntryPatrolSettingsService::parseBudget)
                .orElse(null);
    }

    public Map<String, Object> getSettings() {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("tokenBudgetPerJob", resolveTokenBudgetPerJob());
        return out;
    }

    /**
     * 保存每任务 token 预算：null / 0 = 不限量（存空串）；正数 = 阈值。
     * 仅对新创建的巡检任务生效（创建时快照，设计 §1）。
     */
    @Transactional
    public Map<String, Object> updateTokenBudgetPerJob(Long tokenBudgetPerJob) {
        Long normalized;
        if (tokenBudgetPerJob == null || tokenBudgetPerJob == 0) {
            normalized = null; // 0 与空同义（设计 §3.1 校验规则），存储归一为空
        } else if (tokenBudgetPerJob < 0) {
            throw new IllegalArgumentException("巡检 Token 预算必须为非负整数（0 = 不限量）");
        } else {
            normalized = tokenBudgetPerJob;
        }
        write(normalized == null ? "" : Long.toString(normalized));
        log.info("[EntryPatrol] 巡检 Token 预算设置更新: {}（对之后新建的巡检任务生效）",
                normalized == null ? "不限量" : normalized);
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("success", true);
        result.put("settings", getSettings());
        return result;
    }

    /** 字符串值 → 预算：空/0/非法 → null（不限量，容错旧脏值不阻断巡检）。 */
    static Long parseBudget(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            long parsed = Long.parseLong(trimmed);
            return parsed > 0 ? parsed : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void write(String value) {
        EnvVariable ev = envRepo.findByVarName(KEY_TOKEN_BUDGET_PER_JOB).orElse(new EnvVariable());
        ev.setVarName(KEY_TOKEN_BUDGET_PER_JOB);
        ev.setVarValue(value);
        ev.setVarType("STRING");
        ev.setEnabled(true);
        if (ev.getVarDescription() == null || ev.getVarDescription().isEmpty()) {
            ev.setVarDescription("巡检 Token 预算（每任务，空=不限量）");
        }
        envRepo.save(ev);
    }
}
