package com.codeaudit.code_audit_backend;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;

public class TestDataFlowAnalysis {
    @Test
    public void testDataFlowAnalysis() {
        try {
            // 创建代码解析器
            DefaultCodeParser parser = new DefaultCodeParser();
            
            // 读取完整的文件内容
            String filePath = "/Users/ayahaoe/Documents/trae_projects/Vul/src/main/java/com/example/vuln/controller/InsecureAuthController.java";
            String fullCode = new String(Files.readAllBytes(Paths.get(filePath)));
            
            // 解析测试文件
            CodeParser.ParseResult parseResult = parser.parseSourceFile(filePath);

            for (CodeParser.FieldInfo field : parseResult.getFields()){
                System.out.println("field:"+field.getType()+" "+field.getName());
            }
            
            // 从文件路径提取类名（包含包名）
            String className = extractClassNameFromFilePath(filePath);
            System.out.println("Class Name: " + className);
            
            // 分析每个方法的数据流
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {
                System.out.println("Method: " + method.getName());
                System.out.println("Signature: " + method.getSignature());
                
                // 解析方法签名中的参数类型
                List<String> paramTypes = parseParameterTypesFromSignature(method.getSignature());
                System.out.println("Parameter Types: " + paramTypes);
                
                // 解析返回类型
                String returnType = parseReturnTypeFromSignature(method.getSignature());
                
                // 生成JNI签名
                String jniSignature = generateJNISignature(className, method.getName(), paramTypes, returnType);
                System.out.println("JNI Signature: " + jniSignature);
                
                // 分析数据流，传入完整代码以获取导入信息
                List<CodeParser.DataFlowRelation> dataFlowRelations = parser.analyzeDataFlow(method, fullCode);
                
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
    
    /**
     * 从方法签名中解析参数类型
     * @param signature 方法签名
     * @return 参数类型列表
     */
    private List<String> parseParameterTypesFromSignature(String signature) {
        List<String> paramTypes = new ArrayList<>();
        
        // 找到括号位置
        int start = signature.indexOf('(');
        int end = signature.indexOf(')');
        
        if (start != -1 && end != -1 && start < end) {
            // 提取参数部分
            String paramsPart = signature.substring(start + 1, end).trim();
            
            if (!paramsPart.isEmpty()) {
                // 分割参数
                String[] params = paramsPart.split(",");
                
                for (String param : params) {
                    // 提取参数类型（第一个空格之前的部分）
                    param = param.trim();
                    int spaceIndex = param.indexOf(' ');
                    if (spaceIndex != -1) {
                        String paramType = param.substring(0, spaceIndex).trim();
                        paramTypes.add(paramType);
                    }
                }
            }
        }
        
        return paramTypes;
    }
    
    /**
     * 从文件路径提取类名（包含包名）
     * @param filePath Java文件路径
     * @return 类名（包含包名）
     */
    private String extractClassNameFromFilePath(String filePath) {
        // 移除文件扩展名
        String pathWithoutExt = filePath.replace(".java", "");
        
        // 移除src/main/java前缀
        if (pathWithoutExt.contains("src/main/java")) {
            pathWithoutExt = pathWithoutExt.substring(pathWithoutExt.indexOf("src/main/java") + "src/main/java".length());
        }
        
        // 将路径分隔符替换为点
        String className = pathWithoutExt.replace('/', '.').replace('\\', '.');
        
        // 移除开头的点
        if (className.startsWith(".")) {
            className = className.substring(1);
        }
        
        return className;
    }
    
    /**
     * 生成JNI格式的方法签名
     * @param className 类名（包含包名）
     * @param methodName 方法名
     * @param paramTypes 参数类型列表
     * @param returnType 返回类型
     * @return JNI格式的方法签名
     */
    private String generateJNISignature(String className, String methodName, List<String> paramTypes, String returnType) {
        // 转换类名为JNI格式（将.替换为/）
        String jniClassName = className.replace('.', '/');
        
        // 转换返回类型为JNI格式
        String jniReturnType = convertTypeToJNI(returnType);
        
        // 转换参数类型为JNI格式
        StringBuilder jniParams = new StringBuilder();
        for (String paramType : paramTypes) {
            jniParams.append(convertTypeToJNI(paramType));
        }
        
        // 组合成完整的JNI签名
        return jniClassName + "." + methodName + "(" + jniParams.toString() + ")" + jniReturnType;
    }
    
    /**
     * 将Java类型转换为JNI格式
     * @param type Java类型
     * @return JNI格式的类型
     */
    private String convertTypeToJNI(String type) {
        // 基本类型映射
        switch (type) {
            case "void": return "V";
            case "boolean": return "Z";
            case "byte": return "B";
            case "char": return "C";
            case "short": return "S";
            case "int": return "I";
            case "long": return "J";
            case "float": return "F";
            case "double": return "D";
            default:
                // 引用类型，格式为L包名/类名;
                if (type.contains(".")) {
                    return "L" + type.replace('.', '/') + ";";
                } else {
                    // 简单类名，假设在当前包
                    return "L" + type + ";";
                }
        }
    }
    
    /**
     * 从方法签名中解析返回类型
     * @param signature 方法签名
     * @return 返回类型
     */
    private String parseReturnTypeFromSignature(String signature) {
        int end = signature.indexOf('(');
        if (end != -1) {
            String returnPart = signature.substring(0, end).trim();
            // 提取返回类型（最后一个空格之前的部分）
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }
}