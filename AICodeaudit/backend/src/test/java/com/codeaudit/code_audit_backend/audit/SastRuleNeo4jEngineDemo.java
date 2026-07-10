package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashMap;

/**
 * SastRuleNeo4jEngine演示类
 * 展示引擎的核心功能和使用方式
 * 不依赖外部框架，直接演示核心逻辑
 */
public class SastRuleNeo4jEngineDemo {

    /**
     * 模拟SAST规则引擎的核心匹配逻辑
     */
    public static boolean matchesRule(Method method, String ruleType, java.util.regex.Pattern pattern) {
        // 检查方法名、类名和签名是否匹配模式
        boolean matchesMethodName = pattern.matcher(method.getName()).matches();
        boolean matchesClassName = pattern.matcher(method.getClassName()).matches();
        boolean matchesSignature = pattern.matcher(method.getSignature()).matches();

        // 根据规则类型进行额外检查
        switch (ruleType) {
            case "injection":
                // 检查是否包含注入风险相关的方法名或类名
                return matchesMethodName || matchesClassName;
            case "auth":
                // 检查是否包含认证相关的方法名或类名
                return matchesMethodName || matchesClassName;
            case "data_exposure":
                // 检查是否包含敏感数据处理的方法名或类名
                return matchesMethodName || matchesClassName;
            case "xxe":
                // 检查是否包含XML处理的方法名或类名
                return matchesMethodName || matchesClassName;
            case "access_control":
                // 检查是否包含访问控制相关的方法名或类名
                return matchesMethodName || matchesClassName;
            case "config_error":
                // 检查是否包含配置相关的方法名或类名
                return matchesMethodName || matchesClassName;
            case "xss":
                // 检查是否包含XSS风险的方法名或类名
                return matchesMethodName || matchesClassName;
            case "deserialization":
                // 检查是否包含反序列化操作的方法名或类名
                return matchesMethodName || matchesClassName;
            case "vulnerable_components":
                // 检查是否使用了特定组件的方法名或类名
                return matchesMethodName || matchesClassName;
            case "logging":
                // 检查是否包含日志记录相关的方法名或类名
                return matchesMethodName || matchesClassName;
            default:
                // 通用检查，匹配方法名、类名或签名
                return matchesMethodName || matchesClassName || matchesSignature;
        }
    }

    /**
     * 演示SAST规则匹配过程
     */
    public static void demonstrateRuleMatching() {
        // 创建模拟的方法数据
        List<Method> mockMethods = new ArrayList<Method>();
        
        // 可能存在SQL注入的方法
        Method sqlMethod = new Method();
        sqlMethod.setLogicalId("com.example.UserDao.getUser");
        sqlMethod.setId(MethodNeo4jIds.storageId(1L, sqlMethod.getLogicalId()));
        sqlMethod.setName("getUser");
        sqlMethod.setClassName("com.example.UserDao");
        sqlMethod.setSignature("(String)User");
        sqlMethod.setProjectId(1L);
        mockMethods.add(sqlMethod);

        // 可能存在认证缺陷的方法
        Method authMethod = new Method();
        authMethod.setLogicalId("com.example.AuthService.verifyToken");
        authMethod.setId(MethodNeo4jIds.storageId(1L, authMethod.getLogicalId()));
        authMethod.setName("verifyToken");
        authMethod.setClassName("com.example.AuthService");
        authMethod.setSignature("(String)boolean");
        authMethod.setProjectId(1L);
        mockMethods.add(authMethod);

        // 普通方法
        Method normalMethod = new Method();
        normalMethod.setLogicalId("com.example.Utils.formatDate");
        normalMethod.setId(MethodNeo4jIds.storageId(1L, normalMethod.getLogicalId()));
        normalMethod.setName("formatDate");
        normalMethod.setClassName("com.example.Utils");
        normalMethod.setSignature("(Date)String");
        normalMethod.setProjectId(1L);
        mockMethods.add(normalMethod);

        // 创建模拟的SAST规则
        List<SastRule> mockRules = new ArrayList<SastRule>();
        
        // 注入攻击规则
        SastRule injectionRule = new SastRule();
        injectionRule.setId(1L);
        injectionRule.setRuleName("SQL注入检测");
        injectionRule.setRuleDescription("检测可能的SQL注入漏洞");
        injectionRule.setSeverity("HIGH");
        injectionRule.setRuleType("injection");
        injectionRule.setPattern(".*get.*");
        injectionRule.setEnabled(true);
        mockRules.add(injectionRule);

        // 认证缺陷规则
        SastRule authRule = new SastRule();
        authRule.setId(2L);
        authRule.setRuleName("认证绕过检测");
        authRule.setRuleDescription("检测可能的认证绕过漏洞");
        authRule.setSeverity("HIGH");
        authRule.setRuleType("auth");
        authRule.setPattern(".*verify.*");
        authRule.setEnabled(true);
        mockRules.add(authRule);

        // 执行规则匹配演示
        System.out.println("====================================");
        System.out.println("SAST规则引擎演示");
        System.out.println("====================================");
        System.out.println("演示数据:");
        System.out.println("方法数量: " + mockMethods.size());
        System.out.println("规则数量: " + mockRules.size());
        System.out.println();

        // 遍历规则执行匹配
        Map<Long, List<Method>> resultMap = new HashMap<Long, List<Method>>();

        for (SastRule rule : mockRules) {
            System.out.println("执行规则: " + rule.getRuleName());
            System.out.println("规则类型: " + rule.getRuleType());
            System.out.println("严重程度: " + rule.getSeverity());
            System.out.println("匹配模式: " + rule.getPattern());
            
            // 编译正则表达式
            java.util.regex.Pattern regexPattern = java.util.regex.Pattern.compile(rule.getPattern());
            
            List<Method> matchedMethods = new ArrayList<Method>();
            
            // 匹配方法
            for (Method method : mockMethods) {
                if (matchesRule(method, rule.getRuleType(), regexPattern)) {
                    matchedMethods.add(method);
                    System.out.println("  ✓ 匹配: " + method.getClassName() + "." + method.getName() + method.getSignature());
                } else {
                    System.out.println("  ✗ 不匹配: " + method.getClassName() + "." + method.getName() + method.getSignature());
                }
            }
            
            if (!matchedMethods.isEmpty()) {
                resultMap.put(rule.getId(), matchedMethods);
                System.out.println("  总计匹配: " + matchedMethods.size() + " 个方法");
            } else {
                System.out.println("  总计匹配: 0 个方法");
            }
            
            System.out.println();
        }

        // 打印最终结果
        System.out.println("====================================");
        System.out.println("演示结果总结:");
        System.out.println("====================================");
        System.out.println("匹配到规则的方法总数: " + resultMap.size());
        System.out.println();

        for (Map.Entry<Long, List<Method>> entry : resultMap.entrySet()) {
            Long ruleId = entry.getKey();
            List<Method> matchedMethods = entry.getValue();
            
            // 查找对应的规则
            SastRule matchedRule = null;
            for (SastRule rule : mockRules) {
                if (rule.getId().equals(ruleId)) {
                    matchedRule = rule;
                    break;
                }
            }

            if (matchedRule != null) {
                System.out.println("规则: " + matchedRule.getRuleName() + " (" + matchedRule.getRuleType() + ")");
                System.out.println("严重程度: " + matchedRule.getSeverity());
                System.out.println("匹配到的方法数量: " + matchedMethods.size());
                System.out.println();
            }
        }

        System.out.println("====================================");
        System.out.println("演示完成!");
        System.out.println("====================================");
    }

    /**
     * 主方法，运行演示
     */
    public static void main(String[] args) {
        demonstrateRuleMatching();
    }
}
