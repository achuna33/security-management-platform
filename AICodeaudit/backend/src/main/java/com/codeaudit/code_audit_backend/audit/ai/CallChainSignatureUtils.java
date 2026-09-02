package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * JVM 方法签名工具：调用链 logicalId（含返回类型描述符）与 Java 源码解析结果对齐。
 */
public final class CallChainSignatureUtils {

    private CallChainSignatureUtils() {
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

    /** 兼容旧调用：不含返回类型。 */
    public static String generateJniSignature(String className, String methodName,
                                               List<String> paramTypes, String returnType) {
        return generateFullJvmKey(className, methodName, paramTypes, returnType);
    }

    /**
     * 从 {@link CodeParser.MethodInfo} 生成全部索引别名（含/不含返回类型）。
     */
    public static List<String> indexKeysForMethod(String className, CodeParser.MethodInfo method) {
        return indexKeysForMethod(className, method, null);
    }

    /**
     * 从 {@link CodeParser.MethodInfo} 生成全部索引别名，支持同包类型名补全。
     *
     * <p>当 {@code packageName} 非空时，对参数/返回类型中不含 '.' 的简单名，
     * 额外尝试以 {@code packageName.SimpleName} 补全 FQN 生成一组别名 key，
     * 覆盖同包类无 import 导致简单名无法与调用图 JNI 描述符对齐的场景。
     */
    public static List<String> indexKeysForMethod(String className, CodeParser.MethodInfo method,
                                                   String packageName) {
        Set<String> keys = new LinkedHashSet<>();
        if (method == null || className == null) {
            return new ArrayList<>();
        }
        List<String> paramTypes = new ArrayList<>();
        if (method.getParameters() != null) {
            for (CodeParser.ParameterInfo p : method.getParameters()) {
                if (p != null && p.getType() != null) {
                    paramTypes.add(p.getType());
                }
            }
        }
        String returnType = method.getReturnType();

        String full = generateFullJvmKey(className, method.getName(), paramTypes, returnType);
        keys.add(full);
        String withoutReturn = stripReturnDescriptor(full);
        if (withoutReturn != null) {
            keys.add(withoutReturn);
        }

        // 当 packageName 有效时，对含简单名（无 '.'）的参数/返回类型用同包 FQN 重新生成别名
        if (packageName != null && !packageName.isEmpty()) {
            boolean hasSimpleName = false;
            for (String p : paramTypes) {
                if (p != null && !p.contains(".") && !isPrimitive(p)) {
                    hasSimpleName = true;
                    break;
                }
            }
            if (!hasSimpleName && returnType != null && !returnType.contains(".")
                    && !isPrimitive(returnType) && !"void".equals(returnType)) {
                hasSimpleName = true;
            }
            if (hasSimpleName) {
                List<String> resolvedParams = new ArrayList<>();
                for (String p : paramTypes) {
                    resolvedParams.add(qualifyWithPackage(p, packageName));
                }
                String resolvedReturn = qualifyWithPackage(returnType, packageName);
                String fullQualified = generateFullJvmKey(className, method.getName(),
                        resolvedParams, resolvedReturn);
                keys.add(fullQualified);
                String withoutReturnQ = stripReturnDescriptor(fullQualified);
                if (withoutReturnQ != null) {
                    keys.add(withoutReturnQ);
                }
            }
        }

        return new ArrayList<>(keys);
    }

    /**
     * 对简单类型名（无 '.'、非基本类型、非 void）前缀 packageName，其余原样返回。
     */
    static String qualifyWithPackage(String typeName, String packageName) {
        if (typeName == null || typeName.isEmpty() || packageName == null || packageName.isEmpty()) {
            return typeName;
        }
        String base = typeName.trim();
        // 泛型擦除
        int lt = base.indexOf('<');
        String suffix = "";
        if (lt >= 0) {
            suffix = base.substring(lt);
            base = base.substring(0, lt).trim();
        }
        // 数组维度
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

    private static boolean isPrimitive(String type) {
        switch (type) {
            case "void": case "boolean": case "byte": case "char":
            case "short": case "int": case "long": case "float": case "double":
                return true;
            default:
                return false;
        }
    }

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
     * 扩展 lookup：原签名、规范化、去返回类型、构造函数别名等。
     * 同时生成装箱→原始类型展开的候选（AI 有时将 boolean 写成 Ljava/lang/Boolean;）。
     */
    public static List<String> allLookupKeys(String chainSignature) {
        Set<String> keys = new LinkedHashSet<>();
        if (chainSignature == null || chainSignature.isEmpty()) {
            return new ArrayList<>();
        }
        keys.add(chainSignature);
        String normalized = CallChainSignatureNormalizer.normalize(chainSignature);
        if (normalized != null) {
            keys.add(normalized);
        }
        String withoutReturn = stripReturnDescriptor(chainSignature);
        if (withoutReturn != null) {
            keys.add(withoutReturn);
        }
        String withoutReturnNorm = stripReturnDescriptor(normalized);
        if (withoutReturnNorm != null) {
            keys.add(withoutReturnNorm);
        }
        addConstructorAliasKeys(keys, chainSignature);
        if (normalized != null) {
            addConstructorAliasKeys(keys, normalized);
        }
        // If the signature contains boxed JNI wrapper types, also add unboxed variants so that
        // a signature with Ljava/lang/Boolean; matches an archive entry keyed with Z.
        String unboxed = unboxJniDescriptors(chainSignature);
        if (unboxed != null && !unboxed.equals(chainSignature)) {
            keys.add(unboxed);
            String unboxedWithoutReturn = stripReturnDescriptor(unboxed);
            if (unboxedWithoutReturn != null) {
                keys.add(unboxedWithoutReturn);
            }
            addConstructorAliasKeys(keys, unboxed);
        }
        return new ArrayList<>(keys);
    }

    /**
     * Replaces boxed-primitive JNI descriptors (e.g. {@code Ljava/lang/Boolean;}) with their
     * primitive equivalents ({@code Z}) throughout the parameter and return sections of a JVM
     * method descriptor.  Returns the original string unchanged when no substitution is needed.
     */
    public static String unboxJniDescriptors(String sig) {
        if (sig == null || !sig.contains("Ljava/lang/")) {
            return sig;
        }
        int open = sig.indexOf('(');
        int close = sig.lastIndexOf(')');
        if (open < 0 || close <= open) {
            return sig;
        }
        String params = sig.substring(open + 1, close);
        String unboxedParams = replaceBoxedJni(params);
        String returnPart = sig.substring(close + 1);
        String unboxedReturn = replaceBoxedJni(returnPart);
        if (unboxedParams.equals(params) && unboxedReturn.equals(returnPart)) {
            return sig;
        }
        return sig.substring(0, open + 1) + unboxedParams + ")" + unboxedReturn;
    }

    private static String replaceBoxedJni(String s) {
        return s.replace("Ljava/lang/Boolean;", "Z")
                .replace("Ljava/lang/Byte;", "B")
                .replace("Ljava/lang/Character;", "C")
                .replace("Ljava/lang/Short;", "S")
                .replace("Ljava/lang/Integer;", "I")
                .replace("Ljava/lang/Long;", "J")
                .replace("Ljava/lang/Float;", "F")
                .replace("Ljava/lang/Double;", "D");
    }

    private static void addConstructorAliasKeys(Set<String> keys, String logicalSignature) {
        if (logicalSignature == null) {
            return;
        }
        int paren = logicalSignature.indexOf('(');
        if (paren <= 0) {
            return;
        }
        int lastDot = logicalSignature.lastIndexOf('.', paren);
        if (lastDot < 0) {
            return;
        }
        String methodPart = logicalSignature.substring(lastDot + 1, paren);
        if (methodPart.isEmpty()) {
            keys.add(logicalSignature);
        } else if ("<init>".equals(methodPart)) {
            String classFqn = logicalSignature.substring(0, lastDot);
            int dollar = classFqn.lastIndexOf('$');
            int dot = classFqn.lastIndexOf('.');
            int sep = Math.max(dollar, dot);
            String simple = sep >= 0 ? classFqn.substring(sep + 1) : classFqn;
            if (!simple.isEmpty()) {
                keys.add(classFqn + "." + simple + logicalSignature.substring(paren));
            }
        }
    }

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
        if (paramsPart.startsWith("L") || paramsPart.indexOf('/') >= 0 || paramsPart.length() == 1) {
            return parseJvmParameterDescriptors(paramsPart);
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
        int end = signature.indexOf(')');
        if (end != -1) {
            String returnPart = signature.substring(0, end).trim();
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }

    private static List<String> parseJvmParameterDescriptors(String paramsPart) {
        List<String> types = new ArrayList<>();
        int i = 0;
        while (i < paramsPart.length()) {
            int[] consumed = readOneJvmType(paramsPart, i);
            if (consumed == null) {
                break;
            }
            types.add(jvmDescriptorToJavaType(paramsPart.substring(consumed[0], consumed[1])));
            i = consumed[1];
            if (i < paramsPart.length() && paramsPart.charAt(i) == ',') {
                i++;
            }
        }
        return types;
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
        return new int[] {start, i + 1};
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

    private static List<String> splitSourceParameters(String paramsPart) {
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

    private static int findMatchingCloseParen(String s, int open) {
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

    static String convertTypeToJni(String type) {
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
     * 将源码中的简单类型名解析为 FQN（与调用图生成器常见约定一致）。
     */
    static String resolveJavaType(String type) {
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
}
