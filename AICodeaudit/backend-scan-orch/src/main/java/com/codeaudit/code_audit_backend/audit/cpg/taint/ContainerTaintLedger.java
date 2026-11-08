package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.expr.ArrayInitializerExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.Statement;
import com.github.javaparser.ast.stmt.TryStmt;
import com.github.javaparser.ast.stmt.WhileStmt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 容器污点账本（TODO-162 第三轮能力提升，设计见
 * docs/容器污点账本设计与逐例预测.md）：键/索引敏感（L1）的容器传播模型，
 * 替代整容器布尔污点（L0）——「容器进过一个污点值 → 所有读出全污点」的误报结构来源。
 *
 * <p>语义：put 常量键强更新（干净值洗白同键旧污点）、put 非常量键置 ⊤、
 * add 按追加游标入账（列表抽象序列）、remove 常量位/键出账（序列前移）、
 * get 常量键/位查账（缺键/越界保守看 ⊤）、get 非常量看任一污点或 ⊤、
 * 别名赋值共享账本引用、容器作实参传入其他方法即逃逸（置 ⊤——宁可回退
 * L0 行为，不产生假「干净」）。
 *
 * <p>架构落点：一趟<b>线序</b>扫描（语句序是强更新的前提），把读点判定物化成
 * 普通污点种子并入 {@link SingleMethodTaintAnalyzer} 的既有 fixpoint；
 * fixpoint 语义零改动。未注册容器（如 request.getParameterMap() 结果）不介入
 * ——其整体污点语义由 webSources + scope 关系既有路径承载。</p>
 */
public final class ContainerTaintLedger {

    private ContainerTaintLedger() {
    }

    /** 账本标记类型（tainted map 的 value 占位，与 SourceClassifier 无关）。 */
    public static final String TAINT_MARKER = "<container-ledger>";

    /**
     * 线序扫描方法体容器操作。
     *
     * @param method      目标方法（按名+形参数在 fullCode 中定位声明）
     * @param fullCode    完整源码
     * @param seedTainted 初始污点变量名（webSources / 形参回退的并集）
     * @return 读点变量 → 判定理由（仅含<b>污点</b>读；干净读不出现——桥移除后天然干净）
     */
    public static Map<String, String> scan(CodeParser.MethodInfo method, String fullCode, Set<String> seedTainted) {
        return scan(method, fullCode, seedTainted, null).getReads();
    }

    /** scan 结果（TODO-209/J1）：污点读点 + 净读调用键（cleanValues 口径）。 */
    public static final class ScanResult {
        private final Map<String, String> reads;
        private final Set<String> cleanReadKeys;

        ScanResult(Map<String, String> reads, Set<String> cleanReadKeys) {
            this.reads = reads;
            this.cleanReadKeys = cleanReadKeys;
        }

        public Map<String, String> getReads() {
            return reads;
        }

        public Set<String> getCleanReadKeys() {
            return cleanReadKeys;
        }
    }

    /**
     * 线序扫描方法体容器操作（TODO-209/J1 预置重载）。
     *
     * @param containerKeyPresets 容器预置切片（形参/变量名 → 污键集合）：跨跳投影在此重建——
     *                            预注入 Container.keys[污键]=true / sequence[污位]=true，与方法内
     *                            put 语句同语义参与后续线序/强更新（方法体 new 注册同名容器视为
     *                            重绑，预置被覆盖——正确语义）。null/空 = 无预置（行为同三参版）。
     */
    public static ScanResult scan(CodeParser.MethodInfo method, String fullCode, Set<String> seedTainted,
            Map<String, Map<String, Boolean>> containerKeyPresets) {
        Map<String, String> reads = new LinkedHashMap<String, String>();
        if (method == null || fullCode == null || fullCode.trim().isEmpty()) {
            return new ScanResult(reads, new LinkedHashSet<String>());
        }
        Set<String> cleanReadKeys = new LinkedHashSet<String>();
        try {
            ParseResult<CompilationUnit> parsed = JavaParsers.light().parse(fullCode);
            if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
                return new ScanResult(reads, cleanReadKeys);
            }
            MethodDeclaration md = findMethod(parsed.getResult().get(), method);
            if (md == null || !md.getBody().isPresent()) {
                return new ScanResult(reads, cleanReadKeys);
            }
            State state = new State(seedTainted);
            applyKeyPresets(state, containerKeyPresets);
            walk(md.getBody().get().getStatements(), state, reads);
            cleanReadKeys.addAll(state.cleanReadKeys);
        } catch (Exception e) {
            // 账本失败不阻断主分析（回退到无账本行为）
        }
        return new ScanResult(reads, cleanReadKeys);
    }

    /**
     * 对指定容器变量提取污键投影（TODO-209/J1 携带侧）：线序终态下该容器的污键/污位集合。
     *
     * <p>语义与保守方向：目标变量的<b>逃逸调用不置 ⊤</b>（提取场景恰恰是"方法把容器传给
     * 下游"——若照常置 ⊤ 终态快照永远退化为整体污）；其他路径（非常量键污点入账等）仍可
     * 置 ⊤。返回值：未注册 / ⊤ / 空投影 → null（null = 无精确投影可用，调用方走整体保守）；
     * 纯数字字符串是 List 位序（与 scan 预置的 parseIndex 同口径）。终态快照对"传参后才
     * put"的形态过近似（多报污键），方向单调：只少减 FP 不增 FN。
     */
    public static Map<String, Boolean> extractTaintedProjection(CodeParser.MethodInfo method, String fullCode,
            Set<String> seedTainted, String containerVarName) {
        if (method == null || fullCode == null || fullCode.trim().isEmpty() || containerVarName == null) {
            return null;
        }
        try {
            ParseResult<CompilationUnit> parsed = JavaParsers.light().parse(fullCode);
            if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
                return null;
            }
            MethodDeclaration md = findMethod(parsed.getResult().get(), method);
            if (md == null || !md.getBody().isPresent()) {
                return null;
            }
            State state = new State(seedTainted);
            state.escapeExempt = containerVarName; // 目标逃逸不置 ⊤（见方法注释）
            walk(md.getBody().get().getStatements(), state, new LinkedHashMap<String, String>());
            Container c = state.containers.get(containerVarName);
            if (c == null || c.top) {
                return null;
            }
            // 全键位视图（不只污键）：净键显式入账是接收跳"判净的证据"——只传污键会让未提及
            // 键在接收跳缺账 → decideGet 走 anyTainted 保守判污（J1 单测逮住的语义缺口）。
            // 键空间为空（注册但零操作）→ null（无键位信息，整体保守）。
            Map<String, Boolean> out = new LinkedHashMap<String, Boolean>();
            for (Map.Entry<String, Boolean> e : c.keys.entrySet()) {
                out.put(e.getKey(), e.getValue());
            }
            for (int i = 0; i < c.sequence.size(); i++) {
                out.put(String.valueOf(i), c.sequence.get(i));
            }
            return out.isEmpty() ? null : out;
        } catch (Exception e) {
            return null; // 提取失败不阻断（回退整体保守）
        }
    }

    /** 预置切片注入（全键位视图）：键全数字 → List 位序（sequence 补位填 false 后按视图置值），
     * 否则 Map 常量键。净键入账 = 接收跳 decideGet 的判净证据（与污键强更新同语义参与线序）。 */
    private static void applyKeyPresets(State state, Map<String, Map<String, Boolean>> containerKeyPresets) {
        if (containerKeyPresets == null || containerKeyPresets.isEmpty()) {
            return;
        }
        for (Map.Entry<String, Map<String, Boolean>> entry : containerKeyPresets.entrySet()) {
            if (entry.getValue() == null || entry.getValue().isEmpty()) {
                continue;
            }
            Container c = state.containers.get(entry.getKey());
            if (c == null) {
                c = new Container();
                state.containers.put(entry.getKey(), c);
            }
            for (Map.Entry<String, Boolean> kv : entry.getValue().entrySet()) {
                Boolean tainted = kv.getValue() == null ? Boolean.FALSE : kv.getValue();
                Integer idx = parseIndex(kv.getKey());
                if (idx != null && idx.intValue() >= 0) {
                    c.listMode = true;
                    while (c.sequence.size() <= idx.intValue()) {
                        c.sequence.add(Boolean.FALSE);
                    }
                    c.sequence.set(idx.intValue(), tainted);
                } else {
                    c.mapMode = true;
                    c.keys.put(kv.getKey(), tainted);
                }
            }
        }
    }

    /** 纯非负整数字符串 → 下标（预置/投影两端同口径）。 */
    private static Integer parseIndex(String s) {
        if (s == null || s.isEmpty()) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return null;
            }
        }
        try {
            return Integer.valueOf(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // 线序遍历状态
    // ------------------------------------------------------------------

    private static final class State {
        /** 不可清除的种子（收集器断言的 Web 源变量——再推导不得反杀：param = request.getParameter(...) 的 RHS 叶子是 request 而非种子本身）。 */
        final Set<String> seeds;
        /** 迷你拷贝传播污点集（种子 + 语句序内推导；强更新：干净赋值即刻出集，种子除外）。 */
        final Set<String> tainted;
        /** 容器变量 → 账本（别名共享同一引用）。 */
        final Map<String, Container> containers = new HashMap<String, Container>();
        /** TODO-209/J1 净读调用键（cleanValues 口径：接收侧 fixpoint 用来抵消 isTainted 词边界
         *  正则对 receiver 整体污的拉污——m.get("safe") 的 safe 不因 \bm\b 匹配而污）。 */
        final Set<String> cleanReadKeys = new LinkedHashSet<String>();
        /** TODO-209/J1 逃逸豁免变量名：该变量作为实参传给下游方法时不置 ⊤（投影提取场景专用；
         *  null = 不豁免——scan 主路径行为零变化）。 */
        String escapeExempt;

        State(Set<String> seeds) {
            this.seeds = new HashSet<String>(seeds);
            this.tainted = new HashSet<String>(seeds);
        }

        /** 深拷贝（容器账本随拷，别名共享关系保持——同一 Container 实例拷贝后仍共享）。 */
        State copy() {
            State copied = new State(new HashSet<String>(tainted));
            copied.cleanReadKeys.addAll(cleanReadKeys);
            Map<Container, Container> cloned = new HashMap<Container, Container>();
            for (Map.Entry<String, Container> entry : containers.entrySet()) {
                Container source = entry.getValue();
                Container copy = cloned.get(source);
                if (copy == null) {
                    copy = new Container();
                    copy.listMode = source.listMode;
                    copy.mapMode = source.mapMode;
                    copy.top = source.top;
                    copy.sequence.addAll(source.sequence);
                    copy.keys.putAll(source.keys);
                    cloned.put(source, copy);
                }
                copied.containers.put(entry.getKey(), copy);
            }
            return copied;
        }

        /** 汇合并集（may 分析）：污点取并；容器账本按键/位 OR 合并，序列长度分叉退 ⊤（不产假干净）。 */
        void join(State other) {
            tainted.addAll(other.tainted);
            for (Map.Entry<String, Container> entry : other.containers.entrySet()) {
                Container mine = containers.get(entry.getKey());
                Container theirs = entry.getValue();
                if (mine == null) {
                    containers.put(entry.getKey(), theirs);
                } else if (mine != theirs) {
                    mergeInto(mine, theirs);
                }
            }
        }

        private static void mergeInto(Container mine, Container theirs) {
            mine.top = mine.top || theirs.top;
            mine.listMode = mine.listMode || theirs.listMode;
            mine.mapMode = mine.mapMode || theirs.mapMode;
            if (mine.sequence.size() == theirs.sequence.size()) {
                for (int i = 0; i < mine.sequence.size(); i++) {
                    mine.sequence.set(i, Boolean.valueOf(mine.sequence.get(i).booleanValue()
                            || theirs.sequence.get(i).booleanValue()));
                }
            } else if (anyTainted(theirs)) {
                mine.top = true;
            }
            for (Map.Entry<String, Boolean> key : theirs.keys.entrySet()) {
                Boolean previous = mine.keys.get(key.getKey());
                mine.keys.put(key.getKey(), Boolean.valueOf(
                        (previous != null && previous.booleanValue()) || key.getValue().booleanValue()));
            }
        }
    }

    /** 容器账本：列表抽象序列 + 常量键账 + 逃逸/未知键 ⊤ 位。 */
    private static final class Container {
        final List<Boolean> sequence = new ArrayList<Boolean>();
        final Map<String, Boolean> keys = new LinkedHashMap<String, Boolean>();
        boolean listMode;
        boolean mapMode;
        boolean top;
    }

    private static void walk(List<Statement> statements, State state, Map<String, String> reads) {
        for (Statement stmt : statements) {
            if (stmt.isExpressionStmt()) {
                handleExpression(stmt.asExpressionStmt().getExpression(), state, reads);
            } else if (stmt.isBlockStmt()) {
                walk(stmt.asBlockStmt().getStatements(), state, reads);
            } else if (stmt.isIfStmt()) {
                // fork/join：分支体内强执行（同分支内的 add/remove/get 序列操作确定性有效），
                // 汇合点并集——「if (param == null) param = ""」守卫的干净赋值在 join 时
                // 与未走该路径的状态并集，不清除污点（模型第一版误杀的真阳性根因）
                IfStmt ifStmt = stmt.asIfStmt();
                State thenState = state.copy();
                walkBlockOrOne(ifStmt.getThenStmt(), thenState, reads);
                if (ifStmt.getElseStmt().isPresent()) {
                    State elseState = state.copy();
                    walkBlockOrOne(ifStmt.getElseStmt().get(), elseState, reads);
                    state.join(thenState);
                    state.join(elseState);
                } else {
                    state.join(thenState);
                }
            } else if (stmt.isTryStmt()) {
                TryStmt tryStmt = stmt.asTryStmt();
                State tryState = state.copy();
                walk(tryStmt.getTryBlock().getStatements(), tryState, reads);
                state.join(tryState);
                for (com.github.javaparser.ast.stmt.CatchClause cc : tryStmt.getCatchClauses()) {
                    State catchState = state.copy();
                    walk(cc.getBody().getStatements(), catchState, reads);
                    state.join(catchState);
                }
                if (tryStmt.getFinallyBlock().isPresent()) {
                    walk(tryStmt.getFinallyBlock().get().getStatements(), state, reads);
                }
            } else if (stmt.isForStmt()) {
                for (Expression init : stmt.asForStmt().getInitialization()) {
                    handleExpression(init, state, reads);
                }
                // 循环体按「至多一趟强执行 + 不进循环」两条路径并集近似
                State bodyState = state.copy();
                walkBlockOrOne(stmt.asForStmt().getBody(), bodyState, reads);
                state.join(bodyState);
            } else if (stmt.isWhileStmt()) {
                State bodyState = state.copy();
                walkBlockOrOne(stmt.asWhileStmt().getBody(), bodyState, reads);
                state.join(bodyState);
            } else if (stmt.isForEachStmt()) {
                // for (T v : container) —— 迭代读 = 任一元素污点或 ⊤
                ForEachStmt fe = stmt.asForEachStmt();
                Expression iterable = fe.getIterable();
                String containerVar = iterable != null && iterable.isNameExpr()
                        ? iterable.asNameExpr().getNameAsString() : null;
                if (containerVar != null && state.containers.containsKey(containerVar)) {
                    Container c = state.containers.get(containerVar);
                    String varName = fe.getVariable().getVariables().get(0).getNameAsString();
                    if (anyTainted(c)) {
                        state.tainted.add(varName);
                    } else if (!state.seeds.contains(varName)) {
                        state.tainted.remove(varName);
                    }
                }
                State bodyState = state.copy();
                walkBlockOrOne(fe.getBody(), bodyState, reads);
                state.join(bodyState);
            }
        }
    }

    private static void walkBlockOrOne(Statement stmt, State state, Map<String, String> reads) {
        if (stmt.isBlockStmt()) {
            walk(stmt.asBlockStmt().getStatements(), state, reads);
        } else {
            List<Statement> one = new ArrayList<Statement>(1);
            one.add(stmt);
            walk(one, state, reads);
        }
    }

    /**
     * 处理一条表达式（声明/赋值 targetVarName 可空；独立调用语句 target 为 null）。
     * 返回是否已按容器读语义物化判定（true 时跳过通用传播）。
     */
    private static void handleExpression(Expression expr, State state, Map<String, String> reads) {
        if (expr.isVariableDeclarationExpr()) {
            for (com.github.javaparser.ast.body.VariableDeclarator vd : expr.asVariableDeclarationExpr().getVariables()) {
                if (vd.getInitializer().isPresent()) {
                    handleAssignment(vd.getNameAsString(), vd.getInitializer().get(), state, reads);
                }
            }
        } else if (expr.isAssignExpr()) {
            AssignExpr ae = expr.asAssignExpr();
            if (ae.getTarget().isNameExpr()) {
                handleAssignment(ae.getTarget().asNameExpr().getNameAsString(), ae.getValue(), state, reads);
            } else {
                // obj.field = value / arr[i] = value：按逃逸面扫描即可
                escapeScan(ae.getValue(), state);
            }
        } else if (expr.isMethodCallExpr()) {
            applyContainerOp(expr.asMethodCallExpr(), null, state, reads);
        }
    }

    private static void handleAssignment(String name, Expression rawInit, State state, Map<String, String> reads) {
        Expression init = unwrap(rawInit);
        if (init.isMethodCallExpr()) {
            boolean materialized = applyContainerOp(init.asMethodCallExpr(), name, state, reads);
            if (materialized) {
                return;
            }
        } else if (init.isNameExpr()) {
            String src = init.asNameExpr().getNameAsString();
            Container aliased = state.containers.get(src);
            if (aliased != null) {
                state.containers.put(name, aliased); // 别名共享账本引用
            }
            if (state.tainted.contains(src)) {
                state.tainted.add(name);
            } else if (!state.seeds.contains(name)) {
                state.tainted.remove(name);
            }
            return;
        } else if (init.isObjectCreationExpr()) {
            ObjectCreationExpr ctor = init.asObjectCreationExpr();
            // 泛型归一化：new java.util.ArrayList<String>() 的 asString() 含 "<String>"，
            // 后缀匹配前剥掉（第一版漏注册的根因——账本全程空转）
            String type = ctor.getType().asString().split("<")[0].trim();
            if (type.endsWith("Map") || type.endsWith("HashMap") || type.endsWith("LinkedHashMap")
                    || type.endsWith("TreeMap") || type.endsWith("Hashtable") || type.endsWith("ConcurrentHashMap")) {
                Container c = new Container();
                c.mapMode = true;
                state.containers.put(name, c);
                return;
            }
            if (type.endsWith("List") || type.endsWith("ArrayList") || type.endsWith("LinkedList")
                    || type.endsWith("Vector") || type.endsWith("Stack") || type.endsWith("Deque") || type.endsWith("ArrayDeque")) {
                Container c = new Container();
                c.listMode = true;
                state.containers.put(name, c);
                return;
            }
            // new String(x) / new StringBuilder(x)：构造实参传播
            if (ctorArgsTainted(ctor, state)) {
                state.tainted.add(name);
            } else if (!state.seeds.contains(name)) {
                state.tainted.remove(name);
            }
            return;
        }
        // 通用传播：表达式叶子含污点变量 → 污点（含方法调用实参链、二元拼接等）
        escapeScan(init, state);
        if (expressionTainted(init, state)) {
            state.tainted.add(name);
        } else if (!state.seeds.contains(name)) {
            state.tainted.remove(name);
        }
    }

    /**
     * 容器操作语义。返回 true 表示本次是「容器读」且已物化判定（调用方跳过通用传播）。
     */
    private static boolean applyContainerOp(MethodCallExpr mc, String targetVar, State state, Map<String, String> reads) {
        String op = mc.getNameAsString();
        String receiver = mc.getScope().isPresent() && mc.getScope().get().isNameExpr()
                ? mc.getScope().get().asNameExpr().getNameAsString() : null;
        if (receiver == null) {
            escapeScan(mc, state);
            return false;
        }
        Container c = state.containers.get(receiver);
        boolean mutationOrRead = op.equals("put") || op.equals("putIfAbsent") || op.equals("add")
                || op.equals("addFirst") || op.equals("addLast") || op.equals("addAll")
                || op.equals("remove") || op.equals("get") || op.equals("getOrDefault");
        if (c == null) {
            if (mutationOrRead) {
                return false; // 未注册容器：账本不介入（request.getParameterMap 等既有路径承载）
            }
            escapeScan(mc, state);
            return false;
        }
        List<Expression> args = mc.getArguments();
        if (op.equals("put") && args.size() >= 2) {
            c.mapMode = true;
            String key = constStringKey(args.get(0));
            boolean valueTainted = expressionTainted(args.get(args.size() - 1), state);
            if (key != null) {
                c.keys.put(key, Boolean.valueOf(valueTainted)); // 常量键：强更新（干净值洗白）
            } else if (valueTainted) {
                c.top = true; // 非常量键的污点入账：只能置 ⊤
            }
            return false;
        }
        if ((op.equals("add") || op.equals("addLast") || op.equals("offer") || op.equals("push")) && !args.isEmpty()) {
            c.listMode = true;
            c.sequence.add(Boolean.valueOf(expressionTainted(args.get(args.size() - 1), state)));
            return false;
        }
        if (op.equals("addFirst") && !args.isEmpty()) {
            c.listMode = true;
            c.sequence.add(0, Boolean.valueOf(expressionTainted(args.get(0), state)));
            return false;
        }
        if (op.equals("remove") && args.size() == 1) {
            Integer idx = constIndex(args.get(0));
            String key = constStringKey(args.get(0));
            if (idx != null && c.listMode && idx.intValue() >= 0 && idx.intValue() < c.sequence.size()) {
                c.sequence.remove(idx.intValue()); // 按位出账（序列前移）
            } else if (key != null && c.mapMode) {
                c.keys.remove(key);
            }
            // 按值 remove（非常量对象）：无法定位，忽略（不产假干净，可能漏一次洗白——见设计边界）
            return false;
        }
        if ((op.equals("get") || op.equals("getOrDefault")) && !args.isEmpty() && targetVar != null) {
            String reason = decideGet(c, args.get(0), state, receiver);
            if (reason != null) {
                state.tainted.add(targetVar);
                reads.put(targetVar, reason);
            } else {
                // TODO-209/J1 净读调用键：键位有账判净的证据——供 fixpoint cleanValues 抵消
                // isTainted 词边界正则对 receiver 整体污的拉污（口径 = 调用文本，失配方向安全）
                state.cleanReadKeys.add(mc.toString());
            }
            if (reason == null && !state.seeds.contains(targetVar)) {
                state.tainted.remove(targetVar); // 干净读：出污点集（种子除外）
                // 第四轮：干净读同步出 reads 输出（线序强更新）——同一变量先污点读
                // 后干净读（bar = m.get("keyB"); bar = m.get("keyA") 形态）此前 reads
                // 仍持旧污点判定，调用方按种子喂给 fixpoint 产生结构性误报
                // （OWASP BenchmarkTest00513/01943 家族）。reads 取线序终态口径。
                reads.remove(targetVar);
            }
            return true;
        }
        // 其他方法（contains/size/isEmpty…或意外方法）：容器状态不受影响；实参做逃逸扫描
        escapeScan(mc, state);
        return false;
    }

    /** 读点判定：污点返回理由，干净返回 null。 */
    private static String decideGet(Container c, Expression keyExpr, State state, String receiver) {
        Integer idx = constIndex(keyExpr);
        String key = constStringKey(keyExpr);
        if (idx != null && c.listMode) {
            if (idx.intValue() >= 0 && idx.intValue() < c.sequence.size()) {
                return c.sequence.get(idx.intValue()).booleanValue()
                        ? "容器账本命中：列表位 " + idx + " 持污点"
                        : null;
            }
            return anyTainted(c) ? "容器账本：列表常量位越界，保守看任一污点" : null;
        }
        if (key != null && c.mapMode) {
            Boolean hit = c.keys.get(key);
            if (hit != null) {
                return hit.booleanValue() ? "容器账本命中：常量键 \"" + key + "\" 持污点" : null;
            }
            return anyTainted(c) ? "容器账本：常量键缺账，保守看任一污点" : null;
        }
        return anyTainted(c) ? "容器账本：非常量键/位，任一元素污点" : null;
    }

    private static boolean anyTainted(Container c) {
        if (c.top) {
            return true;
        }
        for (Boolean b : c.sequence) {
            if (b.booleanValue()) {
                return true;
            }
        }
        return c.keys.containsValue(Boolean.TRUE);
    }

    // ------------------------------------------------------------------
    // 逃逸：容器变量作为实参传入其他方法 → 账本置 ⊤
    // ------------------------------------------------------------------

    private static void escapeScan(Expression expr, State state) {
        if (expr == null || state.containers.isEmpty()) {
            return;
        }
        for (MethodCallExpr mc : expr.findAll(MethodCallExpr.class)) {
            String receiver = mc.getScope().isPresent() && mc.getScope().get().isNameExpr()
                    ? mc.getScope().get().asNameExpr().getNameAsString() : null;
            for (Expression arg : mc.getArguments()) {
                if (!arg.isNameExpr()) {
                    continue;
                }
                String argName = arg.asNameExpr().getNameAsString();
                if (argName.equals(receiver)) {
                    continue; // 接收者自身的键/索引实参不是逃逸
                }
                Container c = state.containers.get(argName);
                if (c != null && !argName.equals(state.escapeExempt)) {
                    c.top = true; // 逃逸：宁可回退 L0 行为，不产假干净
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 表达式污点与常量识别
    // ------------------------------------------------------------------

    private static boolean expressionTainted(Expression expr, State state) {
        for (NameExpr leaf : expr.findAll(NameExpr.class)) {
            if (state.tainted.contains(leaf.getNameAsString())) {
                return true;
            }
        }
        return false;
    }

    private static boolean ctorArgsTainted(ObjectCreationExpr ctor, State state) {
        for (Expression arg : ctor.getArguments()) {
            if (expressionTainted(arg, state)) {
                return true;
            }
        }
        return false;
    }

    private static Expression unwrap(Expression expr) {
        Expression current = expr;
        while (current.isCastExpr() || current.isEnclosedExpr()) {
            current = current.isCastExpr()
                    ? current.asCastExpr().getExpression()
                    : current.asEnclosedExpr().getInner();
        }
        return current;
    }

    private static Integer constIndex(Expression expr) {
        Expression unwrapped = unwrap(expr);
        if (unwrapped.isIntegerLiteralExpr()) {
            try {
                return Integer.valueOf(unwrapped.asIntegerLiteralExpr().asInt());
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    private static String constStringKey(Expression expr) {
        Expression unwrapped = unwrap(expr);
        if (unwrapped.isStringLiteralExpr()) {
            return unwrapped.asStringLiteralExpr().getValue();
        }
        return null;
    }

    private static MethodDeclaration findMethod(CompilationUnit cu, CodeParser.MethodInfo method) {
        MethodDeclaration firstByName = null;
        for (MethodDeclaration md : cu.findAll(MethodDeclaration.class)) {
            if (!md.getNameAsString().equals(method.getName())) {
                continue;
            }
            int declared = md.getParameters().size();
            int expected = method.getParameters() == null ? 0 : method.getParameters().size();
            if (declared == expected) {
                return md;
            }
            if (firstByName == null) {
                firstByName = md;
            }
        }
        return firstByName;
    }
}
