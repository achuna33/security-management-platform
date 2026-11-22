package com.codeaudit.code_audit_backend.utils;

import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * 方法 id 唯一构造路径（单一描述符体系的目标形态）。
 *
 * <p><b>历史包袱</b>：目前三套 id 构造路径并存——
 * <ol>
 *   <li>字节码声明索引：{@code classFqn + name + ASM desc}（<b>含</b>返回类型，byte[] 记
 *       合法的 {@code [B}）；</li>
 *   <li>源码声明索引：{@code buildJavaMethodKey} → {@code toJvmType}（不含返回类型，
 *       byte[] 记非法描述符 {@code Lbyte[];}，隐式类型兜底表仅 java.lang/util/io
 *       约 70 项）；</li>
 *   <li>AST 节点 id：{@code buildMethodId} → {@code toJvmDesc}（不含返回类型，byte[]
 *       记 {@code [B}，隐式类型兜底表约 170 项，为前者严格超集）。</li>
 * </ol>
 * 源码/字节码两路写入同一 {@code globalDeclarationIndex}，消费端以
 * {@code toAstMethodId} 补丁归一（截断返回类型 + {@code Lbyte[];}→{@code [B}）。
 * 未覆盖的分歧（隐式类型表差异、内部类 {@code $} 归一等）继续以幽灵节点形式断链
 * （AVUL-SAST-00022003 同族）。</p>
 *
 * <p><b>迁移步骤</b>（全部落地）：
 * <ol>
 *   <li>✅ 本类 + 一致性测试（分歧台账，见 DescriptorDivergenceLedgerTest）；</li>
 *   <li>✅ 编码器方言统一：toJvmType 删除 {@code Lbyte[];} 特例（Neo4j 侧无代码依赖
 *       该形态——MethodNeo4jIds/MethodLogicalIdParser 均形态无关透传，图按项目重建），
 *       java.lang/util/io 三段兜底表并入本类隐式表；</li>
 *   <li>✅ 构造路径合一：buildJavaMethodKey / buildMethodId 均委托
 *       {@link #methodNodeId}（编码器引入索引解析回调，消"跨文件未导入简名"分歧；
 *       prescan 拆第三遍保证回调所见类型索引完整）；索引字节码登记与旧生成器字节码
 *       图节点同批去返回类型尾巴——顺带消除同方法双登记（源码+字节码）在裸键
 *       owner.method#N 上的 null 歧义哨兵冲突；</li>
 *   <li>✅ 消费边界防线拆除：toAstMethodId 及其四个调用点删除——索引值（源码/字节码
 *       登记）与反射增强自造兜底 id 均已是 AST 节点 id 同形，一致性由
 *       DescriptorDivergenceLedgerTest 持续锁定。</li>
 * </ol></p>
 *
 * <p><b>残余方言袋</b>（旧生成器源码侧内部自洽对，与索引值无交叠，后续统一）：
 * {@code <clinit>()V}/{@code <field_init>()V}/{@code <init_block>()V} 合成键、
 * 构造器声明/边对的 {@code )V}、外部未解析调用的 {@code )Ljava/lang/Object;}
 * 占位尾。</p>
 *
 * <p><b>规范 key 形状</b>：{@code ownerFqn.name(参数描述符…)}，<b>不含返回类型</b>——
 * AST 解析无法可靠确定返回类型（见 AstInstructionMethodCallGraphGenerator#buildMethodId
 * 的既有结论），字节码侧登记时截断，而不是在每个消费点截断。</p>
 */
public final class JvmMethodIds {

    private JvmMethodIds() {
    }

    // ══════════════════════════════════════════════════════════════════════
    // ASM 描述符 → 规范 id（字节码登记/字节码图节点构造用）
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 将 {@code owner.name + ASM desc} 形态的字节码 id 转为规范形态：
     * 截断返回类型尾巴 + {@code Lbyte[];} → {@code [B}。
     *
     * <p>迁移第 4 步后消费边界防线已拆除——本方法仅剩字节码构造侧职责：
     * 索引字节码登记（registerClassNodeToGlobalIndex）与旧生成器字节码图节点
     * 用它把 ASM desc（含返回类型）转成与源码侧一致的规范形态。
     * replace 对嵌套数组组合安全：{@code [Lbyte[];} → {@code [[B}。</p>
     */
    public static String normalizeIndexId(String exactMethodId) {
        if (exactMethodId == null) {
            return exactMethodId;
        }
        int descStart = exactMethodId.indexOf('(');
        if (descStart < 0) {
            return exactMethodId;
        }
        int descEnd = exactMethodId.indexOf(')', descStart);
        if (descEnd < 0) {
            return exactMethodId;
        }
        // AST 方法节点保留声明参数类型但不带返回值。使用调用点实参类型
        // 会在泛型或子类实参场景下产生不存在的幻影节点。
        String id = exactMethodId.substring(0, descEnd + 1);
        // 源码索引（toJvmType 空间）对 byte[] 记 Lbyte[];（Neo4j 键形态兼容遗留，
        // 非合法 JVM 描述符），AST 声明节点 id（toJvmDesc 空间）记 [B——归一消除该分歧。
        return id.replace("Lbyte[];", "[B");
    }

    // ══════════════════════════════════════════════════════════════════════
    // 规范类型编码器（目标语义；迁移第 3 步起两套 legacy 编码器委托至此）
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 源码类型文本 → 合法 JVM 类型描述符（{@code [B} 形态）。
     *
     * <p>解析顺序：{@code []} 维度剥离 → varargs 省略号（计一维，<b>先于</b>泛型剥离，
     * 修复 legacy toJvmDesc 中 {@code List<String>...} 丢维度的顺序缺陷）→ 泛型截断 →
     * 原始类型单字母 → 引用类型经 importMap → 索引解析回调 → 统一隐式类型表回退。</p>
     *
     * <p>与 legacy 的两处刻意差异（目标语义，非行为兼容）：
     * null/空 串回退 {@code Ljava/lang/Object;}（toJvmType 回退 "V"，是参数位置的语义错误）；
     * varargs 处理先于泛型剥离。</p>
     *
     * @param javaType      源码类型文本（可含 []、...、&lt;泛型&gt;、简名或 FQN）
     * @param importMap     当前文件的简名→FQN 导入表（可为 null）
     * @param indexResolver 嵌套类型 {@code $} 归一回调（语义同
     *                      MethodCallGraphGenerator#resolveIndexedTypeName，入参出参均为
     *                      点分类型名）；传 null 或离线场景传恒等函数
     */
    public static String parameterDescriptor(String javaType,
                                             Map<String, String> importMap,
                                             UnaryOperator<String> indexResolver) {
        UnaryOperator<String> resolver = indexResolver != null ? indexResolver : (type -> type);
        String type = (javaType == null) ? "java.lang.Object" : javaType.trim();
        if (type.isEmpty()) {
            return "Ljava/lang/Object;";
        }
        int dims = 0;
        while (type.endsWith("[]")) {
            dims++;
            type = type.substring(0, type.length() - 2).trim();
        }
        if (type.endsWith("...")) {
            dims++;
            type = type.substring(0, type.length() - 3).trim();
        }
        int genericStart = type.indexOf('<');
        if (genericStart != -1) {
            type = type.substring(0, genericStart).trim();
        }

        String base;
        switch (type) {
            case "void":    base = "V"; break;
            case "boolean": base = "Z"; break;
            case "byte":    base = "B"; break;
            case "char":    base = "C"; break;
            case "short":   base = "S"; break;
            case "int":     base = "I"; break;
            case "long":    base = "J"; break;
            case "float":   base = "F"; break;
            case "double":  base = "D"; break;
            default: {
                String fqn;
                String imported = importMap != null ? importMap.get(type) : null;
                if (imported != null) {
                    fqn = resolver.apply(imported);
                } else if (type.contains(".")) {
                    fqn = resolver.apply(type);
                } else {
                    String implicit = implicitTypeFqn(type);
                    fqn = implicit != null ? implicit : resolver.apply(type);
                }
                base = "L" + fqn.replace('.', '/') + ";";
            }
        }
        StringBuilder sb = new StringBuilder(dims + base.length());
        for (int i = 0; i < dims; i++) {
            sb.append('[');
        }
        return sb.append(base).toString();
    }

    // ══════════════════════════════════════════════════════════════════════
    // 规范 key 形状：ownerFqn.name(参数描述符…)，不含返回类型
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 构建规范方法节点 id。入参为源码类型文本（varargs 传原始的 {@code X...}，
     * 不预拼 {@code []}——维度由本模块统一计算一次，消除调用方形状差异）。
     */
    public static String methodNodeId(String ownerTypeFqn,
                                      String methodName,
                                      List<String> sourceParameterTypes,
                                      Map<String, String> importMap,
                                      UnaryOperator<String> indexResolver) {
        StringBuilder sb = new StringBuilder();
        sb.append(ownerTypeFqn).append('.').append(methodName).append('(');
        if (sourceParameterTypes != null) {
            for (String parameterType : sourceParameterTypes) {
                sb.append(parameterDescriptor(parameterType, importMap, indexResolver));
            }
        }
        return sb.append(')').toString();
    }

    // ══════════════════════════════════════════════════════════════════════
    // 统一隐式类型表（无需 import 自动解析的简名 → FQN）
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 常用 Java 类简名 → FQN，覆盖 java.lang / java.io / java.util / java.util.stream /
     * java.util.concurrent / java.net / java.nio / java.time / javax.servlet /
     * Spring / Jackson 常用类。
     *
     * <p>合并自 AST 空间的 resolveJavaLangFqn（约 170 项）与索引空间 toJvmType 的
     * 兜底表（约 70 项，经核对为前者严格子集，见 JvmMethodIdsTest#implicitTableCoversLegacyEntries）。
     * 迁移第 3 步起两套 legacy 兜底表删除，统一查此处。</p>
     *
     * @return FQN 字符串，或 null（未知类型，交给索引解析回退）
     */
    public static String implicitTypeFqn(String simpleName) {
        if (simpleName == null || simpleName.isEmpty()) {
            return null;
        }
        switch (simpleName) {
            // ── java.lang ─────────────────────────────────────────────────
            case "Object":                   return "java.lang.Object";
            case "String":                   return "java.lang.String";
            case "StringBuilder":            return "java.lang.StringBuilder";
            case "StringBuffer":             return "java.lang.StringBuffer";
            case "Integer":                  return "java.lang.Integer";
            case "Long":                     return "java.lang.Long";
            case "Double":                   return "java.lang.Double";
            case "Float":                    return "java.lang.Float";
            case "Boolean":                  return "java.lang.Boolean";
            case "Byte":                     return "java.lang.Byte";
            case "Short":                    return "java.lang.Short";
            case "Character":                return "java.lang.Character";
            case "Number":                   return "java.lang.Number";
            case "Void":                     return "java.lang.Void";
            case "Math":                     return "java.lang.Math";
            case "System":                   return "java.lang.System";
            case "Runtime":                  return "java.lang.Runtime";
            case "Process":                  return "java.lang.Process";
            case "ProcessBuilder":           return "java.lang.ProcessBuilder";
            case "Thread":                   return "java.lang.Thread";
            case "Runnable":                 return "java.lang.Runnable";
            case "Class":                    return "java.lang.Class";
            case "Enum":                     return "java.lang.Enum";
            case "Comparable":               return "java.lang.Comparable";
            case "Iterable":                 return "java.lang.Iterable";
            case "Cloneable":                return "java.lang.Cloneable";
            case "AutoCloseable":            return "java.lang.AutoCloseable";
            case "Exception":                return "java.lang.Exception";
            case "RuntimeException":         return "java.lang.RuntimeException";
            case "Throwable":                return "java.lang.Throwable";
            case "Error":                    return "java.lang.Error";
            case "NullPointerException":     return "java.lang.NullPointerException";
            case "IllegalArgumentException": return "java.lang.IllegalArgumentException";
            case "IllegalStateException":    return "java.lang.IllegalStateException";
            case "UnsupportedOperationException": return "java.lang.UnsupportedOperationException";
            case "IndexOutOfBoundsException": return "java.lang.IndexOutOfBoundsException";
            case "ArrayIndexOutOfBoundsException": return "java.lang.ArrayIndexOutOfBoundsException";
            case "ClassCastException":       return "java.lang.ClassCastException";
            case "NumberFormatException":    return "java.lang.NumberFormatException";
            case "ArithmeticException":      return "java.lang.ArithmeticException";
            case "StackOverflowError":       return "java.lang.StackOverflowError";
            case "OutOfMemoryError":         return "java.lang.OutOfMemoryError";
            case "InterruptedException":     return "java.lang.InterruptedException";
            case "CloneNotSupportedException": return "java.lang.CloneNotSupportedException";
            // ── java.io ───────────────────────────────────────────────────
            case "InputStream":              return "java.io.InputStream";
            case "OutputStream":             return "java.io.OutputStream";
            case "Reader":                   return "java.io.Reader";
            case "Writer":                   return "java.io.Writer";
            case "InputStreamReader":        return "java.io.InputStreamReader";
            case "OutputStreamWriter":       return "java.io.OutputStreamWriter";
            case "BufferedReader":           return "java.io.BufferedReader";
            case "BufferedWriter":           return "java.io.BufferedWriter";
            case "BufferedInputStream":      return "java.io.BufferedInputStream";
            case "BufferedOutputStream":     return "java.io.BufferedOutputStream";
            case "PrintWriter":              return "java.io.PrintWriter";
            case "PrintStream":              return "java.io.PrintStream";
            case "File":                     return "java.io.File";
            case "FileInputStream":          return "java.io.FileInputStream";
            case "FileOutputStream":         return "java.io.FileOutputStream";
            case "FileReader":               return "java.io.FileReader";
            case "FileWriter":               return "java.io.FileWriter";
            case "ByteArrayInputStream":     return "java.io.ByteArrayInputStream";
            case "ByteArrayOutputStream":    return "java.io.ByteArrayOutputStream";
            case "StringWriter":             return "java.io.StringWriter";
            case "StringReader":             return "java.io.StringReader";
            case "DataInputStream":          return "java.io.DataInputStream";
            case "DataOutputStream":         return "java.io.DataOutputStream";
            case "ObjectInputStream":        return "java.io.ObjectInputStream";
            case "ObjectOutputStream":       return "java.io.ObjectOutputStream";
            case "IOException":              return "java.io.IOException";
            case "FileNotFoundException":    return "java.io.FileNotFoundException";
            case "Serializable":             return "java.io.Serializable";
            // ── java.util ─────────────────────────────────────────────────
            case "List":                     return "java.util.List";
            case "ArrayList":                return "java.util.ArrayList";
            case "LinkedList":               return "java.util.LinkedList";
            case "Set":                      return "java.util.Set";
            case "HashSet":                  return "java.util.HashSet";
            case "TreeSet":                  return "java.util.TreeSet";
            case "LinkedHashSet":            return "java.util.LinkedHashSet";
            case "Map":                      return "java.util.Map";
            case "HashMap":                  return "java.util.HashMap";
            case "TreeMap":                  return "java.util.TreeMap";
            case "LinkedHashMap":            return "java.util.LinkedHashMap";
            case "EnumMap":                  return "java.util.EnumMap";
            case "Collection":               return "java.util.Collection";
            case "Collections":              return "java.util.Collections";
            case "Arrays":                   return "java.util.Arrays";
            case "Iterator":                 return "java.util.Iterator";
            case "ListIterator":             return "java.util.ListIterator";
            case "Optional":                 return "java.util.Optional";
            case "Date":                     return "java.util.Date";
            case "Calendar":                 return "java.util.Calendar";
            case "UUID":                     return "java.util.UUID";
            case "Queue":                    return "java.util.Queue";
            case "Deque":                    return "java.util.Deque";
            case "PriorityQueue":            return "java.util.PriorityQueue";
            case "ArrayDeque":               return "java.util.ArrayDeque";
            case "Stack":                    return "java.util.Stack";
            case "Vector":                   return "java.util.Vector";
            case "Scanner":                  return "java.util.Scanner";
            case "Properties":               return "java.util.Properties";
            case "Random":                   return "java.util.Random";
            case "Objects":                  return "java.util.Objects";
            case "StringJoiner":             return "java.util.StringJoiner";
            case "StringTokenizer":          return "java.util.StringTokenizer";
            // ── java.util.stream ──────────────────────────────────────────
            case "Stream":                   return "java.util.stream.Stream";
            case "Collectors":               return "java.util.stream.Collectors";
            case "IntStream":                return "java.util.stream.IntStream";
            case "LongStream":               return "java.util.stream.LongStream";
            // ── java.util.concurrent ──────────────────────────────────────
            case "Callable":                 return "java.util.concurrent.Callable";
            case "Future":                   return "java.util.concurrent.Future";
            case "CompletableFuture":        return "java.util.concurrent.CompletableFuture";
            case "ExecutorService":          return "java.util.concurrent.ExecutorService";
            case "Executors":                return "java.util.concurrent.Executors";
            case "ThreadPoolExecutor":       return "java.util.concurrent.ThreadPoolExecutor";
            case "CountDownLatch":           return "java.util.concurrent.CountDownLatch";
            case "Semaphore":                return "java.util.concurrent.Semaphore";
            case "CyclicBarrier":            return "java.util.concurrent.CyclicBarrier";
            case "ConcurrentHashMap":        return "java.util.concurrent.ConcurrentHashMap";
            case "AtomicInteger":            return "java.util.concurrent.atomic.AtomicInteger";
            case "AtomicLong":               return "java.util.concurrent.atomic.AtomicLong";
            case "AtomicBoolean":            return "java.util.concurrent.atomic.AtomicBoolean";
            case "AtomicReference":          return "java.util.concurrent.atomic.AtomicReference";
            // ── java.net ──────────────────────────────────────────────────
            case "URL":                      return "java.net.URL";
            case "URI":                      return "java.net.URI";
            case "URLConnection":            return "java.net.URLConnection";
            case "HttpURLConnection":        return "java.net.HttpURLConnection";
            case "Socket":                   return "java.net.Socket";
            case "ServerSocket":             return "java.net.ServerSocket";
            case "InetAddress":              return "java.net.InetAddress";
            // ── java.nio ──────────────────────────────────────────────────
            case "Path":                     return "java.nio.file.Path";
            case "Paths":                    return "java.nio.file.Paths";
            case "Files":                    return "java.nio.file.Files";
            case "ByteBuffer":               return "java.nio.ByteBuffer";
            case "CharBuffer":               return "java.nio.CharBuffer";
            case "Charset":                  return "java.nio.charset.Charset";
            case "StandardCharsets":         return "java.nio.charset.StandardCharsets";
            // ── java.time ─────────────────────────────────────────────────
            case "LocalDate":                return "java.time.LocalDate";
            case "LocalTime":                return "java.time.LocalTime";
            case "LocalDateTime":            return "java.time.LocalDateTime";
            case "ZonedDateTime":            return "java.time.ZonedDateTime";
            case "Instant":                  return "java.time.Instant";
            case "Duration":                 return "java.time.Duration";
            case "Period":                   return "java.time.Period";
            // ── javax / jakarta ───────────────────────────────────────────
            case "HttpServletRequest":       return "javax.servlet.http.HttpServletRequest";
            case "HttpServletResponse":      return "javax.servlet.http.HttpServletResponse";
            case "HttpSession":              return "javax.servlet.http.HttpSession";
            case "ServletContext":           return "javax.servlet.ServletContext";
            // ── Spring / Jackson 常用 ─────────────────────────────────────
            case "ResponseEntity":           return "org.springframework.http.ResponseEntity";
            case "HttpStatus":               return "org.springframework.http.HttpStatus";
            case "ModelAndView":             return "org.springframework.web.servlet.ModelAndView";
            case "RestTemplate":             return "org.springframework.web.client.RestTemplate";
            case "ObjectMapper":             return "com.fasterxml.jackson.databind.ObjectMapper";
            default: return null;
        }
    }
}
