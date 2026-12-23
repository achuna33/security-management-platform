package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Set;

/**
 * 链外「按名字查定义」（双链路共用）：PHP / Python / Go 的函数、方法、类型。
 *
 * <p>补码此前只认两种检索面：链上帧的精确签名，和 Java / C# / PHP 风格的类名 basename。模型用函数名
 * 点名一个不在链上的被调方（{@code get_user_by_id}、{@code recv.M}、{@code helper}）时这两种检索面
 * 都查不到，只能落到「未找到」。这里经 {@link MethodHintResolvers#definitionRef} 把 hint 解析成
 * 「名字 + 文件 / 类 / 接收者提示」，再交给 {@link ProjectArchiveSession} 的源码定义索引定位，
 * 命中后按语法边界取整段定义。
 *
 * <p>「没找到」的口径也在这里统一：只有索引完整检索过、确实没有同名定义（{@link Status#ABSENT}）才允许
 * 调用方明说「不存在」；索引不可用或不完整时只能保持「未定位到，不据此推定」。
 *
 * <p>纯静态工具，不持有 Spring 依赖——两条链路的构造器保持不变。
 */
@Slf4j
public final class DefinitionLookupService {

    /** 候选清单最多列出的同名定义数。 */
    public static final int MAX_CANDIDATES = 8;

    public enum Status {
        /** 取到定义正文。 */
        FOUND,
        /** 取到了，但本会话此前已补发过（去重命中）。 */
        ALREADY_SENT,
        /** 同名多处且 hint 的限定不足以消歧，回候选清单。 */
        CANDIDATES,
        /** 定位到了位置，但正文读不回（文件超过单文件读取上限）。 */
        LOCATED_UNREADABLE,
        /** 索引完整检索过，没有同名定义——只有这一种可以下「不存在」的结论。 */
        ABSENT,
        /** 索引不可用或不完整（归档超过索引上限）：没找到不能当不存在。 */
        NOT_SEARCHED,
        /** 不是按名查定义的适用对象（非脚本语言，或 hint 不是定义形态）。 */
        NOT_APPLICABLE
    }

    /** 一次按名查定义的结果。 */
    @Getter
    public static final class Outcome {
        private final Status status;
        /** FOUND / ALREADY_SENT / CANDIDATES / LOCATED_UNREADABLE 时的补码块，其余为 null。 */
        private final String chunk;
        /** 去重键（entry + 行号 + 语言），FOUND / ALREADY_SENT 时非空。 */
        private final String dedupeKey;
        /** 定位到的限定名与位置（候选 / 未读回时也给出）。 */
        private final String location;
        /** 适用的语言（go / php / python）；NOT_APPLICABLE 时为 null。 */
        private final String language;
        private final MethodHintResolvers.DefinitionRef.Kind kind;

        Outcome(Status status, String chunk, String dedupeKey, String location, String language,
                MethodHintResolvers.DefinitionRef.Kind kind) {
            this.status = status;
            this.chunk = chunk;
            this.dedupeKey = dedupeKey;
            this.location = location;
            this.language = language;
            this.kind = kind;
        }

        /** 是否落在本服务的检索面内（PHP / Python / Go 的定义）。 */
        public boolean isApplicable() {
            return status != Status.NOT_APPLICABLE;
        }

        public boolean isDefinitelyAbsent() {
            return status == Status.ABSENT;
        }

        /** 有可发给模型的补码块。 */
        public boolean hasChunk() {
            return StringUtils.hasText(chunk);
        }
    }

    private static final Outcome NOT_APPLICABLE = new Outcome(
            Status.NOT_APPLICABLE, null, null, null, null, null);

    private DefinitionLookupService() {
    }

    /**
     * 按名字查定义。
     *
     * @param session       归档会话，可空（空则 NOT_SEARCHED）
     * @param language      上下文语言（可空；hint 自带前缀时以 hint 为准）
     * @param methodHint    模型点名的 hint（逻辑签名或退化写法）
     * @param supplemented  本会话已补发集合，可空；FOUND 时写入去重键
     */
    public static Outcome lookup(ProjectArchiveSession session, String language, String methodHint,
                                 Set<String> supplemented) {
        MethodHintResolvers.DefinitionRef ref = MethodHintResolvers.definitionRef(language, methodHint);
        if (ref == null || session == null || !session.isZipReady()) {
            return ref == null ? NOT_APPLICABLE : notSearched(ref);
        }
        String hint = methodHint.trim();
        try {
            ProjectArchiveSession.DefinitionLookup result = resolve(session, ref);
            if (result == null || !result.isSearched()) {
                return notSearched(ref);
            }
            // 裸名字先查函数再查类型时，实际取到的可能是类型块：块头按真实命中的种类写
            MethodHintResolvers.DefinitionRef.Kind kind = result.isType()
                    ? MethodHintResolvers.DefinitionRef.Kind.TYPE : ref.kind;
            String label = result.getLabel();
            String entry = result.getEntry();
            Integer line = result.getLine();
            String location = entry != null ? entry + (line != null ? ":" + line : "") : null;
            if (StringUtils.hasText(result.getBlock())) {
                String key = "def:" + ref.language + ":" + entry + ":" + line + ":" + label;
                boolean again = supplemented != null && supplemented.contains(key);
                if (!again && supplemented != null) {
                    supplemented.add(key);
                }
                String chunk = "### 补充" + kindLabel(kind) + ": " + hint + " → " + label + " @ " + location
                        + "\n```" + fence(ref.language) + "\n" + result.getBlock() + "\n```";
                return new Outcome(again ? Status.ALREADY_SENT : Status.FOUND, chunk, key, location,
                        ref.language, kind);
            }
            List<String> candidates = result.getCandidates();
            if (candidates != null && !candidates.isEmpty()) {
                return new Outcome(Status.CANDIDATES, candidatesChunk(hint, candidates), null, null,
                        ref.language, kind);
            }
            if (entry != null) {
                String chunk = "【已定位 " + hint + " → " + label + " @ " + location
                        + "，但该文件超过单文件读取上限，未能取回正文；"
                        + "可改为核对已取到的调用点，或点名同目录下相关的较小定义】";
                return new Outcome(Status.LOCATED_UNREADABLE, chunk, null, location, ref.language, kind);
            }
            return result.isTruncated() ? notSearched(ref)
                    : new Outcome(Status.ABSENT, null, null, null, ref.language, kind);
        } catch (RuntimeException e) {
            log.warn("按名查定义失败 hint={} language={}: {}", hint, ref.language, e.getMessage());
            return notSearched(ref);
        }
    }

    private static Outcome notSearched(MethodHintResolvers.DefinitionRef ref) {
        return new Outcome(Status.NOT_SEARCHED, null, null, null, ref.language, ref.kind);
    }

    private static ProjectArchiveSession.DefinitionLookup resolve(ProjectArchiveSession session,
                                                                  MethodHintResolvers.DefinitionRef ref) {
        if (ref.kind == MethodHintResolvers.DefinitionRef.Kind.TYPE) {
            return "php".equals(ref.language) ? session.lookupPhpType(ref.file, ref.name) : null;
        }
        if ("python".equals(ref.language)) {
            // 裸名字既可能是函数也可能是类：索引两种都记了
            return session.lookupPythonDefinition(ref.file, ref.name);
        }
        if ("go".equals(ref.language)) {
            return session.lookupGoDefinition(ref.pkg, ref.owner, ref.name);
        }
        ProjectArchiveSession.DefinitionLookup byName =
                session.lookupPhpDefinition(ref.file, ref.owner, ref.name);
        if (!hit(byName) && ref.file == null && !ref.isQualified()) {
            // 裸大写名字也可能是类：函数 / 方法查不到再查类型
            ProjectArchiveSession.DefinitionLookup type = session.lookupPhpType(null, ref.name);
            if (hit(type)) {
                return type;
            }
        }
        return byName;
    }

    private static boolean hit(ProjectArchiveSession.DefinitionLookup result) {
        return result != null && (StringUtils.hasText(result.getBlock())
                || (result.getCandidates() != null && !result.getCandidates().isEmpty()));
    }

    private static String kindLabel(MethodHintResolvers.DefinitionRef.Kind kind) {
        return kind == MethodHintResolvers.DefinitionRef.Kind.TYPE ? "类型定义" : "方法实现";
    }

    private static String fence(String language) {
        return "go".equals(language) ? "go" : "python".equals(language) ? "python" : "php";
    }

    private static String candidatesChunk(String hint, List<String> candidates) {
        StringBuilder sb = new StringBuilder("【候选定义】请求 ").append(hint)
                .append(" 按名字命中多处，请指明其一后重新点名（带文件路径，或补全类名 / 接收者）：");
        int shown = Math.min(candidates.size(), MAX_CANDIDATES);
        for (int i = 0; i < shown; i++) {
            sb.append("\n- ").append(candidates.get(i));
        }
        if (candidates.size() > shown) {
            sb.append("\n（其余 ").append(candidates.size() - shown).append(" 处从略）");
        }
        return sb.toString();
    }

    /**
     * 「找不到」告知的统一口径（双链路共用）。只对落在本服务检索面内的 hint 生效：返回 null 表示
     * 不适用，调用方沿用各自原有文案（Java / C# 的类索引口径不在本服务职责内）。
     *
     * @param methodHint          原始点名
     * @param outcome             同一 hint 的查定义结果
     * @param nearClassGuidance   调用方已算好的相近类名候选，可空
     */
    public static String notFoundNotice(String methodHint, Outcome outcome, String nearClassGuidance) {
        if (outcome == null || !outcome.isApplicable()) {
            return null;
        }
        String tail;
        if (outcome.isDefinitelyAbsent()) {
            tail = "；已按名字检索" + scopeLabel(outcome.getLanguage())
                    + "，未找到该名字（可作为排除性证据使用：源码里没有这个名字的具名定义；"
                    + "闭包、魔术方法、运行时生成、嵌套压缩包与外部服务不在检索面内）";
        } else {
            tail = "；本次按名字的检索面不完整（归档源码超过索引上限或索引不可用），不能据此认定不存在，"
                    + "仍需核实其他命名、生成代码或外部策略";
        }
        return "【无法提供请求方法: " + methodHint + "；未在项目代码包中找到该方法的实现" + tail + "】"
                + (StringUtils.hasText(nearClassGuidance) ? "\n" + nearClassGuidance : "");
    }

    /**
     * 补码块是否只是「接口 / 抽象方法声明」而无方法体。
     * 花括号定界的语言以有无 {@code {} 判断；Python 按缩进定界，def 块本身就是实现——此前 Python
     * 块因为没有花括号被误标成「接口 / 抽象方法声明（无方法体）」并让模型去点实现类。
     */
    public static boolean isDeclarationOnly(String block, String language, String hint) {
        if (!StringUtils.hasText(block)) {
            return false;
        }
        MethodHintResolvers.DefinitionRef ref = MethodHintResolvers.definitionRef(language, hint);
        if (ref != null && "python".equals(ref.language)) {
            return false;
        }
        return block.indexOf('{') < 0;
    }

    /** 检索面描述：与定义索引实际覆盖的定义种类一致。 */
    private static String scopeLabel(String language) {
        if ("go".equals(language)) {
            return "归档内全部 Go 源码的函数 / 方法定义";
        }
        if ("python".equals(language)) {
            return "归档内全部 Python 源码的函数 / 方法定义";
        }
        return "归档内全部 PHP 源码的函数 / 方法 / 类（含接口、trait）定义";
    }
}
