package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.CodeQlRuleRepository;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * 将SastRule中的CodeQL规则迁移到CodeQlRule表中
 */
@Slf4j
@Component
@Order(30)
@RequiredArgsConstructor
public class CodeQlRuleMigration implements ApplicationRunner {

    private final SastRuleRepository sastRuleRepository;
    private final CodeQlRuleRepository codeQlRuleRepository;

    @Override
    public void run(ApplicationArguments args) {
        int migrated = 0;
        // 检查是否已有CodeQL规则
        if (!codeQlRuleRepository.findAll().isEmpty()) {
            log.info("CodeQL规则表已存在数据，跳过迁移");
            return;
        }

        // 初始化默认CodeQL规则
        // 创建新的CodeQlRule
        CodeQlRule rule1 = new CodeQlRule();
        rule1.setRuleName("SQL注入检测");
        rule1.setRuleDescription("检测可能的SQL注入漏洞");
        rule1.setSeverity("CRITICAL");
        rule1.setRuleType("injection");
        rule1.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().hasName(\"createStatement\")\nselect ma, \"Potential SQL injection sink (Statement#createStatement).\"");
        rule1.setEnabled(true);
        codeQlRuleRepository.save(rule1);
        migrated++;

        CodeQlRule rule2 = new CodeQlRule();
        rule2.setRuleName("XSS攻击检测");
        rule2.setRuleDescription("检测可能的跨站脚本攻击漏洞");
        rule2.setSeverity("HIGH");
        rule2.setRuleType("xss");
        rule2.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().hasName(\"print\") and ma.getArgument(0).toString().regexpMatch('.*request.*')\nselect ma, \"Potential reflected XSS output.\"");
        rule2.setEnabled(true);
        codeQlRuleRepository.save(rule2);
        migrated++;

        CodeQlRule rule3 = new CodeQlRule();
        rule3.setRuleName("命令注入检测");
        rule3.setRuleDescription("检测可能的命令注入漏洞");
        rule3.setSeverity("CRITICAL");
        rule3.setRuleType("command_injection");
        rule3.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().getDeclaringType().hasQualifiedName(\"java.lang\", \"Runtime\")\n  and ma.getMethod().hasName(\"exec\")\nselect ma, \"Potential command injection sink (Runtime.exec).\"");
        rule3.setEnabled(true);
        codeQlRuleRepository.save(rule3);
        migrated++;

        CodeQlRule rule4 = new CodeQlRule();
        rule4.setRuleName("文件上传漏洞检测");
        rule4.setRuleDescription("检测可能的文件上传漏洞");
        rule4.setSeverity("HIGH");
        rule4.setRuleType("file_upload");
        rule4.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().hasName(\"transferTo\")\nselect ma, \"File upload sink detected; verify path/content validation.\"");
        rule4.setEnabled(true);
        codeQlRuleRepository.save(rule4);
        migrated++;

        if (migrated > 0) {
            log.info("CodeQL规则迁移完成：已初始化 {} 条默认规则到codeql_rules表", migrated);
        }
    }
}