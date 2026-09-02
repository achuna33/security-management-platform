package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;
import java.util.List;

public class TestParseSourceFileDataFlow {
    @Test
    public void testParseSourceFileDataFlow() {
        try {
            // 创建测试代码
            String testCode = "import java.io.IOException;\n" +
                             "import java.nio.file.Files;\n" +
                             "import java.nio.file.Paths;\n" +
                             "import lombok.extern.slf4j.Slf4j;\n" +
                             "\n" +
                             "@Slf4j\n" +
                             "public class TestParser {\n" +
                             "    public CodeParser.ParseResult parseSourceFile(String filePath) {\n" +
                             "        log.info(\"Parsing source file: {}\", filePath);\n" +
                             "        try {\n" +
                             "            byte[] bytes = Files.readAllBytes(Paths.get(filePath));\n" +
                             "            String code = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);\n" +
                             "            return parseSourceCode(code);\n" +
                             "        } catch (IOException e) {\n" +
                             "            log.error(\"Failed to read source file: {}\", filePath, e);\n" +
                             "            return new CodeParser.ParseResult();\n" +
                             "        }\n" +
                             "    }\n" +
                             "    \n" +
                             "    public CodeParser.ParseResult parseSourceCode(String code) {\n" +
                             "        return new CodeParser.ParseResult();\n" +
                             "    }\n" +
                             "}";
            
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 解析测试代码
            CodeParser.ParseResult parseResult = parser.parseSourceCode(testCode);
            
            // 分析方法的数据流
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                if (method.getName().equals("parseSourceFile")) {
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