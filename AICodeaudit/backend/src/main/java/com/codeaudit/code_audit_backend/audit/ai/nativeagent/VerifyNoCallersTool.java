package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * TODO-123：调用点权威核查——对制品源码做全文本调用点检索。
 *
 * <p>解决「模型不敢从零调用者推出不可达」的认识论缺口：图查询 total=0 只能证明
 * 「图里没有」，模型无法证明图完备；本工具直接对制品源码逐行检索调用点，
 * 返回带覆盖统计（扫描文件数/模块清单/排除的声明类文件）的权威结果——
 * {@code zeroHit=true} 时（且引擎 Source 为 ASSUMED 假设、图查询 total=0），
 * 按规则可判「不可达——不是漏洞」，无需人工复核。
 *
 * <p>上下文注入与 {@link SupplementMethodsTool} 同机制：运行时经
 * {@code ToolContextEnricher} 把 {@link NativeAgentAuditContext} 放进 args["context"]。
 */
public final class VerifyNoCallersTool implements AgentTool {

    public static final String NAME = "verify_no_callers";
    static final String ARG_METHOD = "method";
    static final String ARG_EXCLUDE_DECLARING = "exclude_declaring_class";

    static final String TOOL_ERROR_NO_CONTEXT =
            "TOOL_ERROR: 审计上下文未注入（verify_no_callers 需由运行时注入 context，禁止直接裸调）";
    static final String TOOL_ERROR_NO_ARTIFACT =
            "TOOL_ERROR: 项目制品不可用（zip 会话未就绪），无法做调用点全文核查";

    /** 单次返回的命中明细上限（统计计数不受限）。 */
    private static final int MAX_DETAIL_HITS = 10;
    private static final int MAX_GREP_HITS = 2000;
    private static final int MAX_ENTRY_PATHS = 4000;


    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "对项目制品全部源码做调用点权威核查（全文逐行检索，非图查询）：传入方法签名或 类FQN.方法名，"
                + "返回调用点命中清单，或带覆盖统计（扫描文件数/模块/排除的声明类文件）的权威零命中。"
                + "当引擎 Source 仅为 ASSUMED 假设且图查询 total=0，而本工具 zeroHit=true 时，"
                + "即可判『不可达——不是漏洞』，无需再请求人工复核。";
    }

    @Override
    public JSONObject parametersSchema() {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject properties = new JSONObject();
        JSONObject method = new JSONObject();
        method.put("type", "string");
        method.put("description", "待核查的方法：完整逻辑签名（如 com.ruoyi.Xxx.foo(Ljava/lang/String;)）"
                + "或 类FQN.方法名（如 com.ruoyi.Xxx.foo）。只需类名时会无法定位方法，请带方法名");
        properties.put(ARG_METHOD, method);
        JSONObject excludeDeclaring = new JSONObject();
        excludeDeclaring.put("type", "boolean");
        excludeDeclaring.put("description", "是否排除声明类自身文件（默认 true——定义与类内互调不算外部调用点）");
        properties.put(ARG_EXCLUDE_DECLARING, excludeDeclaring);
        schema.put("properties", properties);
        JSONArray required = new JSONArray();
        required.add(ARG_METHOD);
        schema.put("required", required);
        return schema;
    }

    @Override
    public String execute(Map<String, Object> args) {
        Map<String, Object> safeArgs = args != null ? args : new JSONObject();
        Object ctxArg = safeArgs.get("context");
        if (!(ctxArg instanceof NativeAgentAuditContext)) {
            return TOOL_ERROR_NO_CONTEXT;
        }
        NativeAgentAuditContext ctx = (NativeAgentAuditContext) ctxArg;
        ProjectArchiveSession archive = ctx.getArchiveSession();
        if (archive == null || !archive.isZipReady()) {
            return TOOL_ERROR_NO_ARTIFACT;
        }
        String methodRef = firstNonBlank(
                string(safeArgs.get(ARG_METHOD)), string(safeArgs.get("signature")),
                string(safeArgs.get("nodeKey")));
        if (!StringUtils.hasText(methodRef)) {
            return "BAD_REQUEST: 缺少 method 参数（传完整逻辑签名或 类FQN.方法名）。";
        }
        MethodRef ref = parseMethodRef(methodRef.trim());
        if (ref == null) {
            return "BAD_REQUEST: 无法从 \"" + methodRef + "\" 解析方法名——请传 类FQN.方法名 或完整签名（含方法名）。";
        }
        boolean excludeDeclaring = !Boolean.FALSE.equals(safeArgs.get(ARG_EXCLUDE_DECLARING));

        List<ProjectArchiveSession.GrepHit> hits = archive.grepSourceLines(ref.methodName, MAX_GREP_HITS);
        int scannedFiles = archive.countSourceTextEntries();
        List<String> entryPaths = archive.listSourceTextEntryPaths(MAX_ENTRY_PATHS);
        Set<String> modules = new LinkedHashSet<>();
        for (String path : entryPaths) {
            int slash = path.indexOf('/');
            if (slash > 0) {
                modules.add(path.substring(0, slash));
            }
        }

        int excludedInDeclaring = 0;
        Set<String> declaringFiles = new LinkedHashSet<>();
        JSONArray hitArray = new JSONArray();
        int callSites = 0;
        int ambiguousMentions = 0;
        Pattern callPattern = Pattern.compile(
                "\\.\\s*" + Pattern.quote(ref.methodName) + "\\s*\\(");
        for (ProjectArchiveSession.GrepHit hit : hits) {
            String base = hit.getEntryPath();
            int slash = Math.max(base.lastIndexOf('/'), base.lastIndexOf('\\'));
            String fileName = slash >= 0 ? base.substring(slash + 1) : base;
            boolean inDeclaringFile = excludeDeclaring && ref.classSimpleName != null
                    && fileName.startsWith(ref.classSimpleName + ".");
            if (inDeclaringFile) {
                excludedInDeclaring++;
                declaringFiles.add(hit.getEntryPath());
                continue;
            }
            // `.name(` 点调用形态本身即调用充分特征（定义行没有点前缀；同类互调已在声明文件排除）
            boolean looksLikeCall = callPattern.matcher(hit.getLine()).find();
            if (looksLikeCall) {
                callSites++;
                if (hitArray.size() < MAX_DETAIL_HITS) {
                    JSONObject item = new JSONObject();
                    item.put("file", hit.getEntryPath());
                    item.put("lineNo", hit.getLineNo());
                    item.put("line", hit.getLine());
                    item.put("kind", "call");
                    hitArray.add(item);
                }
            } else {
                ambiguousMentions++;
                if (hitArray.size() < MAX_DETAIL_HITS) {
                    JSONObject item = new JSONObject();
                    item.put("file", hit.getEntryPath());
                    item.put("lineNo", hit.getLineNo());
                    item.put("line", hit.getLine());
                    item.put("kind", "mention");
                    hitArray.add(item);
                }
            }
        }

        boolean zeroHit = callSites == 0 && ambiguousMentions == 0;
        JSONObject result = new JSONObject(new java.util.LinkedHashMap<String, Object>());
        result.put("method", methodRef.trim());
        result.put("methodName", ref.methodName);
        result.put("scannedFiles", scannedFiles);
        result.put("modules", new JSONArray(new ArrayList<>(modules)));
        result.put("declaringFilesExcluded", new JSONArray(new ArrayList<>(declaringFiles)));
        result.put("excludedLinesInDeclaringFiles", excludedInDeclaring);
        result.put("callSites", callSites);
        result.put("ambiguousMentions", ambiguousMentions);
        result.put("zeroHit", zeroHit);
        result.put("hits", hitArray);
        if (zeroHit) {
            result.put("verdictHint", "权威零命中：制品全部 " + scannedFiles + " 个源码文件（模块 "
                    + modules + "）中，排除声明类外不存在对 " + ref.methodName
                    + " 的任何调用或提及。若引擎 Source 为 ASSUMED 假设且图查询 total=0，"
                    + "可判定该方法在制品内不可达——按规则可终局『不是漏洞』，无需人工复核。");
        } else if (callSites == 0) {
            result.put("verdictHint", "无调用形态命中，但存在 " + ambiguousMentions
                    + " 处非调用提及（注释/字符串/同名子串，见 hits.kind=mention）——请逐条确认后自行判断。");
        } else {
            result.put("verdictHint", "发现 " + callSites + " 处调用点（见 hits.kind=call）——不可达不成立，请按调用方逐个分析可控性。");
        }
        return result.toJSONString();
    }

    /** 解析方法引用：签名（含括号描述符）/ 类FQN.方法名 → 方法名 + 类 simple name（可空）。 */
    static MethodRef parseMethodRef(String ref) {
        if (ref == null) {
            return null;
        }
        String h = ref.trim();
        int paren = h.indexOf('(');
        if (paren > 0) {
            h = h.substring(0, paren);
        }
        int slash = Math.max(h.lastIndexOf('/'), h.lastIndexOf('\\'));
        if (slash >= 0) {
            h = h.substring(slash + 1);
        }
        int dot = h.lastIndexOf('.');
        String methodName;
        String classSimpleName = null;
        if (dot >= 0) {
            methodName = h.substring(dot + 1);
            String cls = h.substring(0, dot);
            int clsDot = cls.lastIndexOf('.');
            classSimpleName = clsDot >= 0 ? cls.substring(clsDot + 1) : cls;
        } else {
            methodName = h;
        }
        if (methodName.isEmpty() || !methodName.matches("[a-zA-Z_$][a-zA-Z0-9_$]*")
                || Character.isUpperCase(methodName.charAt(0))) {
            // 大写开头视为类名（无方法名）或非法标识
            return null;
        }
        return new MethodRef(methodName, classSimpleName);
    }

    static final class MethodRef {
        final String methodName;
        final String classSimpleName;

        MethodRef(String methodName, String classSimpleName) {
            this.methodName = methodName;
            this.classSimpleName = classSimpleName;
        }
    }

    private static String string(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (StringUtils.hasText(v)) {
                return v;
            }
        }
        return null;
    }
}
