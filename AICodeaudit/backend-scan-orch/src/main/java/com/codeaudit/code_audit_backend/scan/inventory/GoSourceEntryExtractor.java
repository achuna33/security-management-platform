package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Go 源入口近似提取器（TODO-191 PR-F）——Go worker 无路由表，以 Handler 形参形态
 * 近似识别对外入口：gin（*gin.Context）/ echo（echo.Context）/ net-http
 * （http.ResponseWriter + *http.Request）。嵌套闭包（鉴权中间件返回的 HandlerFunc）
 * 以「外层函数名$closure」命名——与 GO_DEEP worker 的方法名形态一致（战役实证
 * AuthRequired$closure），保证跨流合并 sinkKey 同键。
 *
 * <p>文本级近似（设计登记边界）：不含函数体作用域解析，多行签名按首行匹配；
 * beego 等 controller 形态（GetXXX 方法）不在本提取器。</p>
 */
public final class GoSourceEntryExtractor {

    private GoSourceEntryExtractor() {
    }

    /** 函数声明（含接收者/具名/匿名闭包，闭包可位于 return 之后——词边界匹配）。捕获：1=接收者 2=函数名（匿名为空）。 */
    private static final Pattern FUNC_DECL = Pattern.compile(
            "\\bfunc\\s*(?:\\(([^)]*)\\)\\s*)?(\\w+)?\\s*\\((.*)$");

    private static final Pattern GIN_CONTEXT_PARAM = Pattern.compile(
            "\\*?gin\\.Context\\b");
    private static final Pattern ECHO_CONTEXT_PARAM = Pattern.compile(
            "\\becho\\.Context\\b");
    private static final Pattern NETHTTP_PARAMS = Pattern.compile(
            "http\\.ResponseWriter\\b.*\\*?http\\.Request\\b");
    /** droplet 框架中间件形态（apisix-dashboard 系）：`(mw *Xxx) Handle(ctx droplet.Context) error`，
     * 结构体内嵌 middleware.BaseMiddleware——非 gin/echo/nethttp 三形态，此前完全不提取
     * （gold-diff dev1 实测：authentication.go 漏洞本体文件零入口）。droplet Handle 方法
     * 即鉴权控制面构造，直接给 middlewareShaped。 */
    private static final Pattern DROPLET_CONTEXT_PARAM = Pattern.compile(
            "\\bdroplet\\.Context\\b");

    /** 中间件形态：参数为 next HandlerFunc/Handler/MiddlewareFunc（鉴权控制面信号，基准评测补）。 */
    private static final Pattern MIDDLEWARE_PARAM = Pattern.compile(
            "\\b\\w*\\.(?:HandlerFunc|MiddlewareFunc)\\b|\\bhttp\\.Handler\\b");

    private static final Pattern WRITE_NAME = Pattern.compile(
            "^(?i).*(save|update|delete|remove|create|add|insert|wipe|submit|modify|edit).*");

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return records;
        }
        // Go 测试文件不是对外入口（gold-diff dev1 实测：ip_filter_test.go 6 个 Test* 闭包
        // 污染入口清单，挤占巡检预算且拉低信噪比）——直接不提取
        if (filePath != null && filePath.toLowerCase(Locale.ROOT).endsWith("_test.go")) {
            return records;
        }
        String[] lines = source.split("\\r?\\n", -1);
        String enclosingFunc = "";
        // 外层函数若为中间件形态（next HandlerFunc 参数），其返回的闭包继承该信号——
        // 鉴权中间件的控制面语义在外层签名，闭包形参只有 Context
        boolean enclosingMiddleware = false;
        for (int i = 0; i < lines.length; i++) {
            Matcher decl = FUNC_DECL.matcher(lines[i]);
            if (!decl.find()) {
                continue;
            }
            String receiver = decl.group(1);
            String name = decl.group(2);
            boolean named = name != null && !name.isEmpty();
            if (named && receiver == null) {
                enclosingFunc = name;
            }
            // 参数文本：签名行 + 续行（最多 3 行）——多行签名容错
            StringBuilder params = new StringBuilder(decl.group(3) != null ? decl.group(3) : "");
            for (int j = i + 1; params.indexOf(")") < 0 && j <= Math.min(i + 3, lines.length - 1); j++) {
                params.append(' ').append(lines[j]);
            }
            String fullSig = params.toString();
            // 签名收口后再判（截到首个顶层右括号前的参数区）；收口后是返回类型段
            int close = findSignatureClose(fullSig);
            String paramText = close >= 0 ? fullSig.substring(0, close) : fullSig;
            String returnType = close >= 0 ? fullSig.substring(close + 1) : "";

            // 中间件两种形态：参数 next 形态（next HandlerFunc）+「返回 HandlerFunc 工厂」形态
            // （func CORS() gin.HandlerFunc —— gold-diff dev1 实测 APISIX 系列 middleware 因只有
            // 返回形态被漏判，priorityScore=1 进不了默认 floor=3，整类鉴权控制面巡检不到）
            boolean paramMiddleware = MIDDLEWARE_PARAM.matcher(paramText).find()
                    || MIDDLEWARE_PARAM.matcher(returnType).find();
            if (named && receiver == null) {
                enclosingMiddleware = paramMiddleware;
            }
            String framework = null;
            if (GIN_CONTEXT_PARAM.matcher(paramText).find()) {
                framework = "gin";
            } else if (ECHO_CONTEXT_PARAM.matcher(paramText).find()) {
                framework = "echo";
            } else if (NETHTTP_PARAMS.matcher(paramText).find()) {
                framework = "nethttp";
            } else if (DROPLET_CONTEXT_PARAM.matcher(paramText).find()) {
                framework = "droplet";
            }
            if (framework == null) {
                continue;
            }
            boolean middlewareShaped = named ? (paramMiddleware || "droplet".equals(framework))
                    : enclosingMiddleware;
            String methodName = named ? name : (enclosingFunc + "$closure");
            EntryRecord record = new EntryRecord();
            record.getParamProfile().setMiddlewareShaped(middlewareShaped);
            record.setFramework(framework);
            record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
            record.setClassName(enclosingFunc.isEmpty() ? methodName : enclosingFunc);
            record.setMethodName(methodName);
            record.setFilePath(filePath);
            record.setLine(i + 1);
            record.setLogicalId(filePath + "#" + methodName + "#" + (i + 1));
            fillProfile(record, named ? name : enclosingFunc, source, i);
            record.setPriorityScore(score(record));
            records.add(record);
        }
        return records;
    }

    /** 括号深度找参数区收口（忽略字符串字面量内括号的粗近似）。 */
    private static int findSignatureClose(String text) {
        int depth = 1;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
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

    private static void fillProfile(EntryRecord record, String baseName, String source, int declLine) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        String lowerName = baseName != null ? baseName.toLowerCase(Locale.ROOT) : "";
        String lowerPath = record.getFilePath() != null ? record.getFilePath().toLowerCase(Locale.ROOT) : "";
        String lowerClass = record.getClassName() != null ? record.getClassName().toLowerCase(Locale.ROOT) : "";
        profile.setAdminFlavored(lowerName.contains("admin") || lowerName.contains("manage")
                || lowerName.contains("console") || lowerPath.contains("admin")
                || lowerClass.contains("admin") || lowerClass.contains("manage"));
        profile.setWriteOperation(WRITE_NAME.matcher(lowerName).matches()
                || lowerName.contains("auth") || lowerName.contains("login") || lowerName.contains("signin"));
        // 函数体窗口（30 行）内取参形态：外部 ID 与角色参数信号
        String[] lines = source.split("\\r?\\n", -1);
        int end = Math.min(lines.length, declLine + 30);
        for (int i = declLine; i < end; i++) {
            String line = lines[i];
            if (line.contains(".Param(\"id\")") || line.contains(".Param(\"uid\")")
                    || line.matches("(?i).*\\.Query\\(\"(\\w*[iI]d|uid)\"\\).*")
                    || line.contains(".PostForm(\"id\"")) {
                profile.setTakesExternalId(true);
            }
            if (line.toLowerCase(Locale.ROOT).matches("(?i).*\\.Query\\(\"role\"\\).*")
                    || line.toLowerCase(Locale.ROOT).contains(".query(\"admin\"")) {
                profile.setTakesRoleParam(true);
            }
        }
    }

    private static int score(EntryRecord record) {
        EntryRecord.ParamProfile p = record.getParamProfile();
        return 1
                + (p.isAdminFlavored() ? 4 : 0)
                + (p.isTakesExternalId() ? 3 : 0)
                + (p.isTakesRoleParam() ? 3 : 0)
                + (p.isWriteOperation() ? 2 : 0)
                // 中间件形态兜底：鉴权控制面即便函数名中性也应过默认 floor=3
                + (p.isMiddlewareShaped() ? 2 : 0);
    }
}
