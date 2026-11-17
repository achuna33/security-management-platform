package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 结构感知切块（工作流 B1）：按「行窗口 + 边界吸附」切块——窗口攒够目标字符后，
 * 只在结构边界（方法体结束回到类层/空行/标题）断开，避免从方法中间腰斩
 * （检查与 return 分家）；保底 MAX 硬切防超长方法拖垮窗口。不上完整 AST，
 * 花括号深度与签名正式的启发式与项目检测器实现风格一致。
 *
 * <p>每块携带 1 起止行号与符号清单（类名/方法名，正则提取），命中可指针化
 * （path:start-end + symbols），供 Agent 决定下一步 read_source_file 精读范围。</p>
 */
final class RagStructureAwareChunker {

    /** 窗口目标字符数（攒够后开始找边界）。与旧 800/80 定长口径同量级。 */
    static final int TARGET_CHARS = 800;
    /** 硬上限：无边界可吸附时强制切断（超长方法）。 */
    static final int MAX_CHARS = 1200;
    /** 过短块向后合并阈值（相邻小块并块，减少碎片）。 */
    static final int MIN_CHARS = 200;
    /** 每块符号上限。 */
    private static final int MAX_SYMBOLS = 6;

    private static final Pattern CLASS_DECL = Pattern.compile(
            "^\\s*(?:@\\w+(\\([^)]*\\))?\\s*)*(?:(?:public|private|protected|static|final|abstract|sealed)\\s+)*"
                    + "(?:class|interface|enum|record|struct)\\s+(\\w+)");
    private static final Pattern JAVA_LIKE_METHOD = Pattern.compile(
            "^\\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default|"
                    + "override|virtual|async|extern)\\s+)+[\\w<>\\[\\],\\s.?]+?(\\w+)\\s*\\(");
    private static final Pattern FUNC_METHOD = Pattern.compile(
            "^\\s*(?:export\\s+)?(?:async\\s+)?(?:func|function|fn|def|sub)\\s+(\\w+)");

    private RagStructureAwareChunker() {
    }

    /** 单个切块：文本 + 1 起止行号。 */
    static final class Piece {
        final String text;
        final int startLine;
        final int endLine;

        Piece(String text, int startLine, int endLine) {
            this.text = text;
            this.startLine = startLine;
            this.endLine = endLine;
        }
    }

    static List<Piece> chunk(String content, String lang) {
        List<Piece> pieces = new ArrayList<Piece>();
        if (content == null || content.trim().isEmpty()) {
            return pieces;
        }
        boolean braceLang = isBraceLang(lang);
        String[] lines = content.replace("\r\n", "\n").split("\n", -1);
        int lastContentLine = 0;
        for (int i = lines.length - 1; i >= 0; i--) {
            if (!lines[i].trim().isEmpty()) {
                lastContentLine = i + 1;
                break;
            }
        }
        int depth = 0;
        List<String> buffer = new ArrayList<String>();
        int bufferStartLine = 1;
        int bufferChars = 0;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            buffer.add(line);
            bufferChars += line.length() + 1;
            int before = depth;
            depth = updateDepth(line, depth);
            boolean boundary = isBoundary(line, depth, before, braceLang, lang);
            if ((bufferChars >= TARGET_CHARS && boundary) || bufferChars >= MAX_CHARS) {
                int endLine = Math.min(i + 1, lastContentLine);
                if (endLine >= bufferStartLine) {
                    pieces.add(new Piece(join(buffer), bufferStartLine, endLine));
                }
                buffer.clear();
                bufferChars = 0;
                bufferStartLine = i + 2;
            }
        }
        if (!buffer.isEmpty()) {
            int endLine = Math.min(lines.length, lastContentLine);
            if (endLine >= bufferStartLine) {
                pieces.add(new Piece(join(buffer), bufferStartLine, endLine));
            }
        }
        return mergeShort(pieces);
    }

    /** 符号提取（类名 + 方法签名名，尽力而为；每块 ≤6 个去重）。 */
    static List<String> extractSymbols(String text) {
        Set<String> symbols = new LinkedHashSet<String>();
        if (text != null) {
            String[] lines = text.split("\n", -1);
            for (String line : lines) {
                if (symbols.size() >= MAX_SYMBOLS) {
                    break;
                }
                collect(CLASS_DECL.matcher(line), 2, symbols);
                collect(JAVA_LIKE_METHOD.matcher(line), 1, symbols);
                collect(FUNC_METHOD.matcher(line), 1, symbols);
            }
        }
        return new ArrayList<String>(symbols);
    }

    /** 文件类别（chunk.kind）：code/config/doc/frontend/other。 */
    static String kindOf(String path) {
        String ext = ext(path);
        if ("java".equals(ext) || "php".equals(ext) || "go".equals(ext) || "py".equals(ext)
                || "cs".equals(ext) || "jsp".equals(ext) || "kt".equals(ext) || "rb".equals(ext)
                || "scala".equals(ext)) {
            return "code";
        }
        if ("properties".equals(ext) || "yml".equals(ext) || "yaml".equals(ext)
                || "xml".equals(ext) || "sql".equals(ext) || "conf".equals(ext)) {
            return "config";
        }
        if ("md".equals(ext) || "txt".equals(ext)) {
            return "doc";
        }
        if ("js".equals(ext) || "ts".equals(ext) || "jsx".equals(ext) || "tsx".equals(ext)
                || "vue".equals(ext) || "css".equals(ext) || "scss".equals(ext)
                || "less".equals(ext) || "html".equals(ext) || "json".equals(ext)) {
            return "frontend";
        }
        return "other";
    }

    /** 语言短码（chunk.lang；未知扩展回退 ext 本身）。 */
    static String langOf(String path) {
        String ext = ext(path);
        if ("yml".equals(ext)) {
            return "yaml";
        }
        return ext;
    }

    private static boolean isBraceLang(String lang) {
        return "java".equals(lang) || "go".equals(lang) || "cs".equals(lang)
                || "js".equals(lang) || "ts".equals(lang) || "jsx".equals(lang)
                || "tsx".equals(lang) || "php".equals(lang) || "kt".equals(lang)
                || "scala".equals(lang) || "cpp".equals(lang) || "c".equals(lang);
    }

    private static int updateDepth(String line, int depth) {
        int opens = 0;
        int closes = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '{') {
                opens++;
            } else if (c == '}') {
                closes++;
            }
        }
        return Math.max(0, depth + opens - closes);
    }

    /**
     * 结构边界判定：花括号语言在「回到类层（depth<=1）且行尾是 }/;/@ 或空行」处吸附；
     * 缩进式语言（py）与方法无关文本（md/txt/config）在空行/标题/顶层 def/class 处吸附。
     */
    private static boolean isBoundary(String line, int depthAfter, int depthBefore,
                                      boolean braceLang, String lang) {
        String trimmed = line.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (braceLang) {
            return depthAfter <= 1 && (trimmed.endsWith("}") || trimmed.endsWith(";")
                    || trimmed.startsWith("@") || trimmed.startsWith("}"));
        }
        if ("py".equals(lang)) {
            return depthAfter == 0 && (trimmed.startsWith("def ") || trimmed.startsWith("class ")
                    || trimmed.startsWith("#"));
        }
        if ("md".equals(lang) || "txt".equals(lang)) {
            return trimmed.startsWith("#");
        }
        // yaml/properties/xml/json 等 config：空行或顶层键
        return depthAfter == 0 && (trimmed.startsWith("- ") || trimmed.matches("^[\\w.-]+[=:].*"));
    }

    private static List<Piece> mergeShort(List<Piece> pieces) {
        List<Piece> merged = new ArrayList<Piece>(pieces.size());
        for (Piece piece : pieces) {
            if (!merged.isEmpty()) {
                Piece last = merged.get(merged.size() - 1);
                if (last.text.length() < MIN_CHARS) {
                    merged.set(merged.size() - 1, new Piece(
                            last.text + "\n" + piece.text, last.startLine, piece.endLine));
                    continue;
                }
            }
            merged.add(piece);
        }
        return merged;
    }

    private static void collect(Matcher matcher, int group, Set<String> symbols) {
        if (matcher.find() && matcher.group(group) != null) {
            symbols.add(matcher.group(group));
        }
    }

    private static String join(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(lines.get(i));
        }
        return sb.toString().trim();
    }

    private static String ext(String path) {
        if (path == null) {
            return "";
        }
        int dot = path.lastIndexOf('.');
        if (dot < 0 || dot == path.length() - 1) {
            return "";
        }
        return path.substring(dot + 1).toLowerCase(Locale.ROOT);
    }
}
