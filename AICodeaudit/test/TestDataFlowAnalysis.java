import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import java.util.List;

public class TestDataFlowAnalysis {
    public static void main(String[] args) {
        try {
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 解析测试文件
            CodeParser.ParseResult parseResult = parser.parseSourceFile("/Users/ayahaoe/Documents/trae_projects/AICodeaudit/test/TestDataFlow.java");
            
            // 分析每个方法的数据流
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                System.out.println("Method: " + method.getName());
                System.out.println("Signature: " + method.getSignature());
                
                // 分析数据流
                List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method);
                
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