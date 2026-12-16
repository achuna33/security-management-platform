package com.codeaudit.code_audit_backend.audit.parser;

import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 代码解析器接口
 * 用于解析Java源码和字节码
 */
public interface CodeParser {
    /**
     * 解析Java源码文件
     * @param filePath 文件路径
     * @return 解析结果
     */
    ParseResult parseSourceFile(String filePath);

    /**
     * 解析Java字节码文件
     * @param filePath 文件路径
     * @return 解析结果
     */
    ParseResult parseBytecodeFile(String filePath);

    /**
     * 解析Java源码字符串
     * @param code 源码字符串
     * @return 解析结果
     */
    ParseResult parseSourceCode(String code);

    /**
     * 解析Java字节码字节数组
     * @param bytecode 字节码字节数组
     * @return 解析结果
     */
    ParseResult parseBytecode(byte[] bytecode);

    /**
     * 获取支持的文件类型
     * @return 支持的文件类型列表
     */
    List<String> getSupportedFileTypes();
    
    /**
     * 分析方法体中的数据流
     * @param method 方法信息
     * @return 数据流关系列表
     */
    List<DataFlowRelation> analyzeDataFlow(MethodInfo method);
    
    /**
     * 分析方法体中的数据流（带完整代码）
     * @param method 方法信息
     * @param fullCode 完整代码字符串
     * @return 数据流关系列表
     */
    List<DataFlowRelation> analyzeDataFlow(MethodInfo method, String fullCode);

    /**
     * 收集 Spring / Servlet 等 Web 输入相关的初始污点（形参绑定注解、request.getParameter 等赋值目标）。
     * 供 CPG 数据流阶段与形参污点合并使用；无完整源码时返回空。
     */
    default Map<String, String> collectWebInputTaintSources(MethodInfo method, String fullCode) {
        return Collections.emptyMap();
    }

    /**
     * TODO-138：收集本方法 Web 输入污点源的细档类别（{@link TaintSource.SourceType} 名称集合：
     * HTTP_PARAMETER/HTTP_BODY/HTTP_HEADER/COOKIE/PATH_VARIABLE/FILE_UPLOAD/SERVER_META），
     * 与 {@link #collectWebInputTaintSources} 同源识别、正交透出，供 finding 级输入源标记使用。
     */
    default java.util.Set<String> collectWebInputTaintSourceCategories(MethodInfo method, String fullCode) {
        return Collections.emptySet();
    }

    /**
     * 收集本方法识别到的源 API 证据形态串（规则级源闸门用）：绑定注解（@RequestParam）、
     * Web 读取方法（getHeader / MultipartFile.getOriginalFilename）、压缩包条目读取
     * （ZipEntry.getName / ZipInputStream.getNextEntry，接收者类型门控）。
     * 供 sourceRequired 规则的落库前源匹配校验（SastRuleNeo4jEngine）。
     */
    default java.util.Set<String> collectSourceApiEvidence(MethodInfo method, String fullCode) {
        return Collections.emptySet();
    }
    
    /**
     * 数据流关系类
     */
    class DataFlowRelation {
        private String sourceVariable;
        private String targetVariable;
        private int line;
        /**
         * 当此关系表示"实参流入方法调用"时，记录该实参在调用处的 0-based 位置索引。
         * 非参数关系（scope→call、call→result 等）保持默认值 -1。
         * 用于 collectTaintedArgIndices 精确确定哪个参数被污染，修复硬编码为 0 的问题。
         */
        private int argIndex = -1;

        public String getSourceVariable() {
            return sourceVariable;
        }

        public void setSourceVariable(String sourceVariable) {

            if (!sourceVariable.contains("[method]")){
                if (sourceVariable.endsWith("()")){
                    sourceVariable = "[method]"+sourceVariable;
                }
            }
            this.sourceVariable = sourceVariable;
        }

        public String getTargetVariable() {
            return targetVariable;
        }

        public void setTargetVariable(String targetVariable) {
            if (!targetVariable.contains("[method]")){
                if (targetVariable.endsWith("()")){
                    targetVariable = "[method]"+targetVariable;
                }
            }
            this.targetVariable = targetVariable;
        }

        public int getLine() {
            return line;
        }

        public void setLine(int line) {
            this.line = line;
        }

        public int getArgIndex() {
            return argIndex;
        }

        public void setArgIndex(int argIndex) {
            this.argIndex = argIndex;
        }
    }

    /**
     * 解析结果类
     */
    class ParseResult {
        /**
         * 类名
         */
        private String className;

        /**
         * 方法列表
         */
        private List<MethodInfo> methods;

        /**
         * 字段列表
         */
        private List<FieldInfo> fields;

        /**
         * 污点来源列表
         */
        private List<TaintSource> taintSources;

        /**
         * 变量列表
         */
        private List<TaintVariable> variables;

        /**
         * 依赖关系
         */
        private Map<String, List<String>> dependencies;

        // Getters and Setters
        public String getClassName() {
            return className;
        }

        public void setClassName(String className) {
            this.className = className;
        }

        public List<MethodInfo> getMethods() {
            return methods;
        }

        public void setMethods(List<MethodInfo> methods) {
            this.methods = methods;
        }

        public List<FieldInfo> getFields() {
            return fields;
        }

        public void setFields(List<FieldInfo> fields) {
            this.fields = fields;
        }

        public List<TaintSource> getTaintSources() {
            return taintSources;
        }

        public void setTaintSources(List<TaintSource> taintSources) {
            this.taintSources = taintSources;
        }

        public List<TaintVariable> getVariables() {
            return variables;
        }

        public void setVariables(List<TaintVariable> variables) {
            this.variables = variables;
        }

        public Map<String, List<String>> getDependencies() {
            return dependencies;
        }

        public void setDependencies(Map<String, List<String>> dependencies) {
            this.dependencies = dependencies;
        }
    }

    /**
     * 方法信息类
     */
    class MethodInfo {
        /**
         * 方法名
         */
        private String name;

        /**
         * 方法签名
         */
        private String signature;

        /**
         * 返回类型
         */
        private String returnType;

        /**
         * 参数列表
         */
        private List<ParameterInfo> parameters;

        /**
         * 方法体代码
         */
        private String body;

        /*
        * 完成方法块
        *
        * */
        private String methodBlock;
        /**
         * 开始行号
         */
        private int startLine;

        /**
         * 结束行号
         */
        private int endLine;

        // Getters and Setters
        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getSignature() {
            return signature;
        }

        public void setSignature(String signature) {
            this.signature = signature;
        }

        public String getReturnType() {
            return returnType;
        }

        public void setReturnType(String returnType) {
            this.returnType = returnType;
        }

        public List<ParameterInfo> getParameters() {
            return parameters;
        }

        public void setParameters(List<ParameterInfo> parameters) {
            this.parameters = parameters;
        }

        public String getBody() {
            return body;
        }

        public void setBody(String body) {
            this.body = body;
        }

        public String getMethodBlock(){return  methodBlock;}
        public void setMethodBlock(String methodBlock){
            this.methodBlock = methodBlock;
        }

        public int getStartLine() {
            return startLine;
        }

        public void setStartLine(int startLine) {
            this.startLine = startLine;
        }

        public int getEndLine() {
            return endLine;
        }

        public void setEndLine(int endLine) {
            this.endLine = endLine;
        }
    }

    /**
     * 参数信息类
     */
    class ParameterInfo {
        /**
         * 参数名
         */
        private String name;

        /**
         * 参数类型
         */
        private String type;

        /**
         * 是否是污点参数
         */
        private boolean isTainted;

        // Getters and Setters
        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public boolean isTainted() {
            return isTainted;
        }

        public void setTainted(boolean tainted) {
            isTainted = tainted;
        }
    }

    /**
     * 字段信息类
     */
    class FieldInfo {
        /**
         * 字段名
         */
        private String name;

        /**
         * 字段类型
         */
        private String type;

        /**
         * 是否是静态字段
         */
        private boolean isStatic;

        /**
         * 是否是污点字段
         */
        private boolean isTainted;

        // Getters and Setters
        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public boolean isStatic() {
            return isStatic;
        }

        public void setStatic(boolean aStatic) {
            isStatic = aStatic;
        }

        public boolean isTainted() {
            return isTainted;
        }

        public void setTainted(boolean tainted) {
            isTainted = tainted;
        }
    }
}
