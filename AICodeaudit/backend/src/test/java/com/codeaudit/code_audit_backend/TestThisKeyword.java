package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

public class TestThisKeyword {
    public static void main(String[] args) {
        // 测试代码，包含this关键字访问字段的情况
        String code = "public class TestClass {" +
                     "    private com.codeaudit.code_audit_backend.service.UserService userService;" +
                     "    " +
                     "    public void testMethod() {" +
                     "        this.userService.getAllUsers();" +
                     "    }" +
                     "}";
        
        // 创建解析器实例
        CodeParser parser = new DefaultCodeParser();
        
        // 解析代码
        CodeParser.ParseResult parseResult = parser.parseSourceCode(code);
        
        // 打印字段信息
        System.out.println("Fields:");
        for (CodeParser.FieldInfo field : parseResult.getFields()) {
            System.out.println("field:" + field.getType() + " " + field.getName());
        }
        
        // 分析数据流
        System.out.println("\nData Flow Relations:");
        for (CodeParser.MethodInfo method : parseResult.getMethods()) {
            System.out.println("Method: " + method.getName());
            System.out.println("Signature: " + method.getSignature());
            
            // 分析数据流
            java.util.List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method, code);
            for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                System.out.println("  Line " + relation.getLine() + ": " + relation.getSourceVariable() + " -> " + relation.getTargetVariable());
            }
        }
    }
}