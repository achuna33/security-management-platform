package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;
import java.util.List;

public class TestChainedMethodCall {
    @Test
    public void testChainedMethodCall() {
        try {
            // 创建测试代码，包含链式方法调用
            String testCode = "public class TestClass {\n" +
                             "    public void testMethod() {\n" +
                             "        // 测试链式方法调用\n" +
                             "        ClassReader classReader = new ClassReader(new byte[0]);\n" +
                             "        String className = classReader.getClassName().replace('/', '.');\n" +
                             "    }\n" +
                             "}\n" +
                             "\n" +
                             "class ClassReader {\n" +
                             "    public ClassReader(byte[] bytes) {\n" +
                             "    }\n" +
                             "    public String getClassName() {\n" +
                             "        return \"com/example/TestClass\";\n" +
                             "    }\n" +
                             "}";
            
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 解析测试代码
            CodeParser.ParseResult parseResult = parser.parseSourceCode(testCode);
            
            // 分析方法的数据流
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                if (method.getName().equals("testMethod")) {
                    System.out.println("Method: " + method.getName());
                    System.out.println("Signature: " + method.getSignature());
                    System.out.println("Method body: " + method.getBody());
                    
                    // 分析数据流，传入完整代码以获取导入信息
                    List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method, testCode);
                    
                    System.out.println("Data Flow Relations:");
                    for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                        System.out.println("  Line " + relation.getLine() + ": " + 
                                relation.getSourceVariable() + " -> " + relation.getTargetVariable());
                    }
                    System.out.println();
                }
            }
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}