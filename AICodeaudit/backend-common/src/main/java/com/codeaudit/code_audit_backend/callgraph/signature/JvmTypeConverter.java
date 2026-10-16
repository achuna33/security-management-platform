package com.codeaudit.code_audit_backend.callgraph.signature;

import java.util.ArrayList;
import java.util.List;

/**
 * Java 源码类型名 &lt;-&gt; JVM/JNI 描述符互转，以及方法签名字符串的参数/返回类型解析。
 *
 * <p>这是 {@code CallChainSignatureUtils} 中已验证正确的转换逻辑（正确处理泛型、数组、
 * 装箱类型、同包简单名补全）迁移到的统一位置，供 {@code utils/}、{@code audit/cpg/}、
 * {@code audit/ai/} 三层共同依赖，避免各自维护一份互相 drift 的私有实现——
 * {@code CPGFlowService} 此前的私有版本对 {@code Map<String, Integer>} 这类带逗号的泛型
 * 会用朴素 {@code split(",")} 切错参数个数，即是这一类重复实现导致的具体 bug。
 */
public final class JvmTypeConverter {

    private JvmTypeConverter() {
    }

    // ---- 源码类型名 -> JNI 描述符 ----

    /**
     * 将 Java 源码类型名（含泛型、数组）转换为 JNI 描述符段，例如
     * {@code java.util.List<String>} -> {@code Ljava/util/List;}，{@code int[]} -> {@code [I}。
     */
    public static String convertTypeToJni(String type) {
        if (type == null) {
            return "V";
        }
        type = type.trim();
        int arr = 0;
        while (type.endsWith("[]")) {
            arr++;
            type = type.substring(0, type.length() - 2).trim();
        }
        int lt = type.indexOf('<');
        if (lt != -1) {
            type = type.substring(0, lt).trim();
        }
        String base;
        switch (type) {
            case "void":
                base = "V";
                break;
            case "boolean":
                base = "Z";
                break;
            case "byte":
                base = "B";
                break;
            case "char":
                base = "C";
                break;
            case "short":
                base = "S";
                break;
            case "int":
                base = "I";
                break;
            case "long":
                base = "J";
                break;
            case "float":
                base = "F";
                break;
            case "double":
                base = "D";
                break;
            default:
                if (type.contains(".")) {
                    base = "L" + type.replace('.', '/') + ";";
                } else {
                    base = "L" + type + ";";
                }
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < arr; i++) {
            sb.append('[');
        }
        sb.append(base);
        return sb.toString();
    }

    /**
     * 将源码中的简单类型名解析为 FQN（与调用图生成器常见约定一致）。非常见类型原样返回。
     */
    public static String resolveJavaType(String type) {
        if (type == null || type.isEmpty()) {
            return type;
        }
        String t = type.trim();
        int lt = t.indexOf('<');
        if (lt != -1) {
            t = t.substring(0, lt).trim();
        }
        while (t.endsWith("[]")) {
            t = t.substring(0, t.length() - 2).trim();
        }
        if (t.contains(".")) {
            return type.trim();
        }
        switch (t) {
            case "String":
                return "java.lang.String";
            case "Integer":
                return "java.lang.Integer";
            case "Long":
                return "java.lang.Long";
            case "Boolean":
                return "java.lang.Boolean";
            case "Object":
                return "java.lang.Object";
            case "List":
                return "java.util.List";
            case "ArrayList":
                return "java.util.ArrayList";
            case "LinkedList":
                return "java.util.LinkedList";
            case "Set":
                return "java.util.Set";
            case "HashSet":
                return "java.util.HashSet";
            case "LinkedHashSet":
                return "java.util.LinkedHashSet";
            case "Map":
                return "java.util.Map";
            case "HashMap":
                return "java.util.HashMap";
            case "LinkedHashMap":
                return "java.util.LinkedHashMap";
            case "Collection":
                return "java.util.Collection";
            case "Optional":
                return "java.util.Optional";
            case "MultipartFile":
                return "org.springframework.web.multipart.MultipartFile";
            case "HttpServletRequest":
                return "javax.servlet.http.HttpServletRequest";
            case "HttpServletResponse":
                return "javax.servlet.http.HttpServletResponse";
            default:
                return type.trim();
        }
    }

    public static boolean isPrimitive(String type) {
        if (type == null) {
            return false;
        }
        switch (type) {
            case "void": case "boolean": case "byte": case "char":
            case "short": case "int": case "long": case "float": case "double":
                return true;
            default:
                return false;
        }
    }

    /**
     * 对简单类型名（无 '.'、非基本类型、非 void）前缀 packageName，其余原样返回。
     */
    public static String qualifyWithPackage(String typeName, String packageName) {
        if (typeName == null || typeName.isEmpty() || packageName == null || packageName.isEmpty()) {
            return typeName;
        }
        String base = typeName.trim();
        int lt = base.indexOf('<');
        String suffix = "";
        if (lt >= 0) {
            suffix = base.substring(lt);
            base = base.substring(0, lt).trim();
        }
        String arrSuffix = "";
        while (base.endsWith("[]")) {
            arrSuffix += "[]";
            base = base.substring(0, base.length() - 2).trim();
        }
        if (base.contains(".") || isPrimitive(base) || "void".equals(base)) {
            return typeName;
        }
        return packageName + "." + base + arrSuffix + suffix;
    }

    /**
     * 生成与调用图 logicalId 一致的完整 JVM 键：{@code Class.method(params)return}。
     */
    public static String generateFullJvmKey(String className, String methodName,
                                             List<String> paramTypes, String returnType) {
        StringBuilder jniParams = new StringBuilder();
        for (String paramType : paramTypes) {
            jniParams.append(convertTypeToJni(resolveJavaType(paramType)));
        }
        String ret = returnType != null && !returnType.isEmpty()
                ? convertTypeToJni(resolveJavaType(returnType))
                : "";
        return className + "." + methodName + "(" + jniParams + ")" + ret;
    }

    public static MethodDescriptor toMethodDescriptor(String className, String methodName,
                                                        List<String> paramTypes, String returnType) {
        List<String> jniParams = new ArrayList<>();
        for (String paramType : paramTypes) {
            jniParams.add(convertTypeToJni(resolveJavaType(paramType)));
        }
        String ret = returnType != null && !returnType.isEmpty()
                ? convertTypeToJni(resolveJavaType(returnType)) : "";
        return MethodDescriptor.of(className, methodName, jniParams, ret);
    }

    // ---- 签名字符串解析 ----

    /**
     * 去掉链上签名末尾的 JVM 返回类型描述符，便于与仅含参数段的键匹配。
     */
    public static String stripReturnDescriptor(String logicalSignature) {
        if (logicalSignature == null || logicalSignature.isEmpty()) {
            return logicalSignature;
        }
        int open = logicalSignature.indexOf('(');
        if (open < 0) {
            return logicalSignature;
        }
        int close = findMatchingCloseParen(logicalSignature, open);
        if (close < 0 || close >= logicalSignature.length() - 1) {
            return logicalSignature;
        }
        String tail = logicalSignature.substring(close + 1);
        if (isJvmReturnDescriptor(tail)) {
            return logicalSignature.substring(0, close + 1);
        }
        return logicalSignature;
    }

    /**
     * 解析方法签名字符串里的参数类型列表——同时支持 JNI 描述符形式
     * （{@code (Lorg/springframework/web/multipart/MultipartFile;)V}）
     * 和源码形式（{@code (@RequestBody Map<String, String> request)}，正确处理泛型逗号）。
     */
    public static List<String> parseParameterTypesFromSignature(String signature) {
        List<String> paramTypes = new ArrayList<>();
        if (signature == null) {
            return paramTypes;
        }
        int start = signature.indexOf('(');
        int end = signature.indexOf(')');
        if (start == -1 || end == -1 || start >= end) {
            return paramTypes;
        }
        String paramsPart = signature.substring(start + 1, end).trim();
        if (paramsPart.isEmpty()) {
            return paramTypes;
        }
        // JNI 描述符判定改为「按描述符文法完整消费」：旧启发式（startsWith("L")）会把源码形
        // 单参 "(Long id)" 误判成 JNI 而解析为空，"(II)" 又因不以 L 开头误走源码分支。
        // 完整消费式两形都能正确分派：JNI 形必被完整消费，源码形必在某字符处失败回退。
        List<String> jniTypes = tryParseJvmParameterDescriptors(paramsPart);
        if (jniTypes != null) {
            return jniTypes;
        }
        for (String param : splitSourceParameters(paramsPart)) {
            String type = extractSourceParameterType(param);
            if (type != null && !type.isEmpty()) {
                paramTypes.add(type);
            }
        }
        return paramTypes;
    }

    public static String parseReturnTypeFromSignature(String signature) {
        if (signature == null) {
            return "void";
        }
        int open = signature.indexOf('(');
        if (open < 0) {
            return "void";
        }
        int close = findMatchingCloseParen(signature, open);
        if (close >= 0 && close < signature.length() - 1) {
            String tail = signature.substring(close + 1);
            if (isJvmReturnDescriptor(tail)) {
                return jvmDescriptorToJavaType(tail);
            }
        }
        // 源码形返回类型锚定在 '(' 之前（"Ret name(" → 最后一个空格前即 Ret）。
        // 旧实现锚 ')' 会把参数表并入返回段，泛型含逗号空格时截出 "Ret name(Map<String," 这类垃圾。
        int end = signature.indexOf('(');
        if (end > 0) {
            String returnPart = signature.substring(0, end).trim();
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }

    /**
     * 按泛型/数组/括号/大括号深度切分逗号分隔的参数列表源码文本，
     * 保证 {@code Map<String, String>} 这样的泛型参数不会被逗号误切开。
     */
    public static List<String> splitSourceParameters(String paramsPart) {
        List<String> params = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        int angleDepth = 0;
        int parenDepth = 0;
        int bracketDepth = 0;
        int braceDepth = 0;
        for (int i = 0; i < paramsPart.length(); i++) {
            char c = paramsPart.charAt(i);
            switch (c) {
                case '<':
                    angleDepth++;
                    break;
                case '>':
                    if (angleDepth > 0) {
                        angleDepth--;
                    }
                    break;
                case '(':
                    parenDepth++;
                    break;
                case ')':
                    if (parenDepth > 0) {
                        parenDepth--;
                    }
                    break;
                case '[':
                    bracketDepth++;
                    break;
                case ']':
                    if (bracketDepth > 0) {
                        bracketDepth--;
                    }
                    break;
                case '{':
                    braceDepth++;
                    break;
                case '}':
                    if (braceDepth > 0) {
                        braceDepth--;
                    }
                    break;
                case ',':
                    if (angleDepth == 0 && parenDepth == 0 && bracketDepth == 0 && braceDepth == 0) {
                        String segment = current.toString().trim();
                        if (!segment.isEmpty()) {
                            params.add(segment);
                        }
                        current.setLength(0);
                        continue;
                    }
                    break;
                default:
                    break;
            }
            current.append(c);
        }
        String tail = current.toString().trim();
        if (!tail.isEmpty()) {
            params.add(tail);
        }
        return params;
    }

    /** 尝试按 JNI 描述符文法解析整个参数段；任一位置不合法或未消费完则返回 null（回退源码解析）。 */
    private static List<String> tryParseJvmParameterDescriptors(String paramsPart) {
        List<String> types = new ArrayList<>();
        int i = 0;
        while (i < paramsPart.length()) {
            if (paramsPart.charAt(i) == ',') {
                i++;
                continue;
            }
            int[] consumed = readOneJvmType(paramsPart, i);
            if (consumed == null) {
                return null;
            }
            types.add(jvmDescriptorToJavaType(paramsPart.substring(consumed[0], consumed[1])));
            i = consumed[1];
        }
        return types.isEmpty() ? null : types;
    }

    private static int[] readOneJvmType(String s, int start) {
        if (start >= s.length()) {
            return null;
        }
        int i = start;
        while (i < s.length() && s.charAt(i) == '[') {
            i++;
        }
        if (i >= s.length()) {
            return null;
        }
        char c = s.charAt(i);
        if (c == 'L') {
            int semi = s.indexOf(';', i);
            if (semi < 0) {
                return null;
            }
            return new int[] {start, semi + 1};
        }
        // 仅原始类型描述符字符可单字符消费；其余字符（如源码形 "int x" 的 'i'）必须失败，
        // 否则源码形会被逐字符"成功"解析成垃圾类型。
        if ("VZBCSIJFD".indexOf(c) >= 0) {
            return new int[] {start, i + 1};
        }
        return null;
    }

    private static boolean isJvmReturnDescriptor(String tail) {
        if (tail == null || tail.isEmpty()) {
            return false;
        }
        char c = tail.charAt(0);
        return c == 'L' || c == '[' || "VZBCSIJFD".indexOf(c) >= 0;
    }

    private static String jvmDescriptorToJavaType(String desc) {
        if (desc == null || desc.isEmpty()) {
            return "java.lang.Object";
        }
        int arr = 0;
        int i = 0;
        while (i < desc.length() && desc.charAt(i) == '[') {
            arr++;
            i++;
        }
        String base;
        if (i >= desc.length()) {
            base = "java.lang.Object";
        } else {
            char c = desc.charAt(i);
            switch (c) {
                case 'V':
                    base = "void";
                    break;
                case 'Z':
                    base = "boolean";
                    break;
                case 'B':
                    base = "byte";
                    break;
                case 'C':
                    base = "char";
                    break;
                case 'S':
                    base = "short";
                    break;
                case 'I':
                    base = "int";
                    break;
                case 'J':
                    base = "long";
                    break;
                case 'F':
                    base = "float";
                    break;
                case 'D':
                    base = "double";
                    break;
                case 'L':
                    int semi = desc.indexOf(';', i);
                    base = desc.substring(i + 1, semi >= 0 ? semi : desc.length()).replace('/', '.');
                    break;
                default:
                    base = "java.lang.Object";
            }
        }
        StringBuilder sb = new StringBuilder(base);
        for (int j = 0; j < arr; j++) {
            sb.append("[]");
        }
        return sb.toString();
    }

    private static String extractSourceParameterType(String parameter) {
        if (parameter == null) {
            return null;
        }
        String param = stripLeadingAnnotationsAndModifiers(parameter.trim());
        if (param.isEmpty()) {
            return null;
        }
        int split = findLastTopLevelWhitespace(param);
        if (split < 0) {
            return param;
        }
        return param.substring(0, split).trim();
    }

    private static String stripLeadingAnnotationsAndModifiers(String parameter) {
        String value = parameter;
        boolean changed;
        do {
            changed = false;
            value = value.trim();
            if (value.startsWith("@")) {
                int next = consumeLeadingAnnotation(value, 0);
                if (next > 0) {
                    value = value.substring(next);
                    changed = true;
                    continue;
                }
            }
            for (String modifier : new String[] {"final"}) {
                if (value.startsWith(modifier) && isBoundary(value, modifier.length())) {
                    value = value.substring(modifier.length());
                    changed = true;
                    break;
                }
            }
        } while (changed);
        return value.trim();
    }

    private static int consumeLeadingAnnotation(String value, int offset) {
        int i = offset + 1;
        while (i < value.length()) {
            char c = value.charAt(i);
            if (Character.isJavaIdentifierPart(c) || c == '.' || c == '$') {
                i++;
                continue;
            }
            break;
        }
        if (i < value.length() && value.charAt(i) == '(') {
            int depth = 1;
            i++;
            while (i < value.length() && depth > 0) {
                char c = value.charAt(i);
                if (c == '(') {
                    depth++;
                } else if (c == ')') {
                    depth--;
                }
                i++;
            }
        }
        return i;
    }

    private static boolean isBoundary(String value, int index) {
        return index >= value.length() || Character.isWhitespace(value.charAt(index));
    }

    private static int findLastTopLevelWhitespace(String value) {
        int angleDepth = 0;
        int parenDepth = 0;
        int bracketDepth = 0;
        for (int i = value.length() - 1; i >= 0; i--) {
            char c = value.charAt(i);
            switch (c) {
                case '>':
                    angleDepth++;
                    break;
                case '<':
                    if (angleDepth > 0) {
                        angleDepth--;
                    }
                    break;
                case ')':
                    parenDepth++;
                    break;
                case '(':
                    if (parenDepth > 0) {
                        parenDepth--;
                    }
                    break;
                case ']':
                    bracketDepth++;
                    break;
                case '[':
                    if (bracketDepth > 0) {
                        bracketDepth--;
                    }
                    break;
                default:
                    if (Character.isWhitespace(c)
                            && angleDepth == 0
                            && parenDepth == 0
                            && bracketDepth == 0) {
                        return i;
                    }
                    break;
            }
        }
        return -1;
    }

    static int findMatchingCloseParen(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }
}
