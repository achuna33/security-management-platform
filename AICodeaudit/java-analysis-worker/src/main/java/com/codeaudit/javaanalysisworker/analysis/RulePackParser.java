package com.codeaudit.javaanalysisworker.analysis;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@Component
public class RulePackParser {

    public RulePack parse(Map<String, Object> analyzerOptions) {
        RulePack parsed = new RulePack();
        if (analyzerOptions == null) {
            parsed.setRules(Collections.<RuleSpec>emptyList());
            return parsed;
        }
        Object rawRulePack = analyzerOptions.get("rulePack");
        if (!(rawRulePack instanceof Map)) {
            parsed.setRules(Collections.<RuleSpec>emptyList());
            return parsed;
        }
        Map<?, ?> rulePack = (Map<?, ?>) rawRulePack;
        parsed.setSchemaVersion(text(rulePack.get("schemaVersion")));
        parsed.setVersion(text(rulePack.get("version")));
        Object rules = rulePack.get("rules");
        if (!(rules instanceof List)) {
            parsed.setRules(Collections.<RuleSpec>emptyList());
            return parsed;
        }
        List<RuleSpec> specs = new ArrayList<RuleSpec>();
        for (Object rawRule : (List<?>) rules) {
            if (rawRule instanceof Map) {
                specs.add(parseRule((Map<?, ?>) rawRule));
            }
        }
        parsed.setRules(specs);
        return parsed;
    }

    private RuleSpec parseRule(Map<?, ?> raw) {
        RuleSpec rule = new RuleSpec();
        rule.setRuleCode(text(raw.get("ruleCode")));
        rule.setName(text(raw.get("name")));
        rule.setDescription(text(raw.get("description")));
        rule.setSeverity(text(raw.get("severity")));
        rule.setType(text(raw.get("type")));
        rule.setKind(text(raw.get("kind")));
        rule.setSourceKinds(textList(raw.get("sourceKinds")));
        rule.setSourcePatterns(textList(raw.get("sourcePatterns")));
        rule.setSinkPatterns(textList(raw.get("sinkPatterns")));
        rule.setSanitizerPatterns(textList(raw.get("sanitizerPatterns")));
        Object options = raw.get("options");
        if (options instanceof Map) {
            rule.setOptions((Map<String, Object>) options);
        }
        return rule;
    }

    private List<String> textList(Object raw) {
        if (!(raw instanceof List)) {
            return Collections.emptyList();
        }
        List<String> result = new ArrayList<String>();
        for (Object item : (List<?>) raw) {
            String value = text(item);
            if (value != null && !value.trim().isEmpty()) {
                result.add(value.trim());
            }
        }
        return result;
    }

    private String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
