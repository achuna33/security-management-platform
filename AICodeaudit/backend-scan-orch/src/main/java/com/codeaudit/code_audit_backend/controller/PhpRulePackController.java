package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.php.PhpSastRuleConfigMigration;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * PHP 规则包导出（三期 M-Q0/M-P4）：GET /api/php/rule-pack →
 * worker RulePack 消费契约的 JSON（version/sinks[].targets）。内置 13 条种子导出为
 * 种子包（target 取五元组 Sink 摘要的纯净段——白名单过滤描述性文本）；
 * 规则管理页「导出规则包」与组织级共享的下行基础。
 */
@RestController
@RequestMapping("/api/php")
public class PhpRulePackController {

    /** worker RulePack::targetKey 同构白名单（小写）。 */
    private static final Pattern TARGET_KEY = Pattern.compile("[a-z0-9_:\\\\>$.\\-]+");

    @GetMapping("/rule-pack")
    public ResponseEntity<Map<String, Object>> exportRulePack() {
        List<Map<String, Object>> sinks = new ArrayList<Map<String, Object>>();
        for (String[] rule : PhpSastRuleConfigMigration.PHP_RULES) {
            String ruleCode = rule[0];
            String severity = rule[1];
            String typeCode = rule[3];
            String summary = rule.length > 4 ? rule[4] : rule[3];
            List<String> targets = new ArrayList<String>();
            for (String raw : summary.split("\\|")) {
                String key = raw.trim().toLowerCase(Locale.ROOT);
                if (!key.isEmpty() && key.length() <= 128 && TARGET_KEY.matcher(key).matches()) {
                    targets.add(key);
                }
            }
            if (targets.isEmpty()) {
                continue;
            }
            Map<String, Object> sink = new LinkedHashMap<String, Object>();
            sink.put("ruleCode", ruleCode);
            sink.put("type", typeCode);
            sink.put("severity", severity.toLowerCase(Locale.ROOT));
            sink.put("targets", targets);
            sinks.add(sink);
        }
        Map<String, Object> pack = new LinkedHashMap<String, Object>();
        pack.put("version", 1);
        pack.put("name", "php-sast-builtin-seed");
        pack.put("sinks", sinks);
        return ResponseEntity.ok(pack);
    }
}
