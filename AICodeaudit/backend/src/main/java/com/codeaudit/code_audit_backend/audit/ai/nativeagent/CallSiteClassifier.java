package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;

import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * TODO-172：调用点命中分类器——{@link VerifyNoCallersTool} 与断点前沿预扫描
 * （chaincontract.FrontierCallSitePrescan）的共享口径，防止两处统计漂移。
 * <p>
 * 口径（与工具既有行为一致）：{@code .name(} 点调用形态记 callSite；其余命中记
 * ambiguousMention（注释/字符串/同名子串）；声明类自身文件按 simple name 前缀整文件排除
 * （定义与类内互调不算外部调用点）。zeroHit = 无调用形态且无提及。
 */
public final class CallSiteClassifier {

    private CallSiteClassifier() {
    }

    /** 分类统计（不含命中明细——预扫描只注计数，明细归工具按需输出）。 */
    public static final class Stats {
        public final int callSites;
        public final int ambiguousMentions;
        public final int excludedInDeclaringFiles;
        public final Set<String> declaringFiles;

        Stats(int callSites, int ambiguousMentions, int excludedInDeclaringFiles, Set<String> declaringFiles) {
            this.callSites = callSites;
            this.ambiguousMentions = ambiguousMentions;
            this.excludedInDeclaringFiles = excludedInDeclaringFiles;
            this.declaringFiles = declaringFiles;
        }

        public boolean isZeroHit() {
            return callSites == 0 && ambiguousMentions == 0;
        }
    }

    /**
     * 对 grep 命中行做调用点分类。excludeDeclaring=true 时按 classSimpleName 前缀排除
     * 声明类文件（与 VerifyNoCallersTool 原实现同判据：文件名以 "Simple." 开头）。
     */
    public static Stats classify(List<ProjectArchiveSession.GrepHit> hits,
                                 VerifyNoCallersTool.MethodRef ref,
                                 boolean excludeDeclaring) {
        int callSites = 0;
        int ambiguousMentions = 0;
        int excludedInDeclaring = 0;
        Set<String> declaringFiles = new java.util.LinkedHashSet<>();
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
            if (callPattern.matcher(hit.getLine()).find()) {
                callSites++;
            } else {
                ambiguousMentions++;
            }
        }
        return new Stats(callSites, ambiguousMentions, excludedInDeclaring, declaringFiles);
    }
}
