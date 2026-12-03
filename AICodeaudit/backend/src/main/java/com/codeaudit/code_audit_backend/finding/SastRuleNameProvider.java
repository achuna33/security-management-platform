package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.integration.vulnops.SastRuleNameSupplier;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 规则目录的规则名集合（结果体验 v2 TODO-240）：供通报载荷过滤「修复建议 = 规则名」。
 * 规则表归 backend 模块所有，通过 ORCH 侧的 {@link SastRuleNameSupplier} 接口反向供数，
 * 避免 scan-orch 反向依赖 backend。读取失败只记日志、返回 null（判别退回字段级比对），不阻断通报。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SastRuleNameProvider implements SastRuleNameSupplier {

    private final SastRuleRepository sastRuleRepository;

    @Override
    public List<String> ruleNames() {
        try {
            List<String> names = new ArrayList<String>();
            for (SastRule rule : sastRuleRepository.findAll()) {
                if (rule != null && rule.getRuleName() != null && !rule.getRuleName().trim().isEmpty()) {
                    names.add(rule.getRuleName());
                }
            }
            return names;
        } catch (Exception ex) {
            log.warn("读取 SAST 规则名集合失败，修复建议判别退回字段级比对: {}", ex.getMessage());
            return null;
        }
    }
}
