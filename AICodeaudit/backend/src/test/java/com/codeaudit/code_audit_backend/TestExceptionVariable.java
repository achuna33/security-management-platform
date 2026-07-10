package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;
import java.util.List;

public class TestExceptionVariable {
    @Test
    public void testExceptionVariable() {
        try {
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 生成包含异常处理的测试代码
            String testCode = "import java.io.IOException;\n" +
                    "public class TestClass {\n" +
                    "    public void testException() {\n" +
                    "        try {\n" +
                    "            Runtime.getRuntime().exec(\"ls\");\n" +
                    "        } catch (IOException e) {\n" +
                    "            e.printStackTrace();\n" +
                    "        }\n" +
                    "    }\n" +
                    "}";
            
            // 解析测试代码
            CodeParser.ParseResult parseResult = parser.parseSourceCode(testCode);
            
            // 分析每个方法的数据流
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                System.out.println("Method: " + method.getName());
                System.out.println("Signature: " + method.getSignature());
                
                // 分析数据流
                List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method, testCode);
                
                System.out.println("Data Flow Relations:");
                for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                    System.out.println("  Line " + relation.getLine() + ": " + 
                            relation.getSourceVariable() + " -> " + relation.getTargetVariable());
                }
                System.out.println();
            }
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}