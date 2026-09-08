package com.codeaudit.code_audit_backend.neo4j;

/**
 * 从调用图 logicalId（JVM 方法键）解析 className / methodName / signature。
 * <p>
 * 须以首个 {@code (} 为界，避免参数描述符 {@code Lcom.foo.Bar;} 中的 {@code .} 干扰拆分（F11）。
 */
public final class MethodLogicalIdParser {

    private MethodLogicalIdParser() {
    }

    public static ParsedMethodKey parse(String logicalId) {
        if (logicalId == null || logicalId.isEmpty()) {
            return new ParsedMethodKey("", "", "");
        }
        int openParen = logicalId.indexOf('(');
        String head;
        String signature;
        if (openParen >= 0) {
            head = logicalId.substring(0, openParen);
            signature = logicalId.substring(openParen);
        } else {
            head = logicalId;
            signature = "";
        }
        int lastDot = head.lastIndexOf('.');
        if (lastDot < 0) {
            return new ParsedMethodKey("", head, signature);
        }
        String className = head.substring(0, lastDot);
        String methodName = head.substring(lastDot + 1);
        return new ParsedMethodKey(className, methodName, signature);
    }

    public static final class ParsedMethodKey {
        private final String className;
        private final String methodName;
        private final String signature;

        public ParsedMethodKey(String className, String methodName, String signature) {
            this.className = className != null ? className : "";
            this.methodName = methodName != null ? methodName : "";
            this.signature = signature != null ? signature : "";
        }

        public String getClassName() {
            return className;
        }

        public String getMethodName() {
            return methodName;
        }

        public String getSignature() {
            return signature;
        }
    }
}
