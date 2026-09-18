package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 调用点上下文键：同一 callee 的不同调用点不得并入同一污点槽。
 */
public final class CallContextKey {

    private CallContextKey() {
    }

    public static String of(String calleeKey, int line, int argIndex) {
        return (calleeKey == null ? "" : calleeKey) + "@" + line + "#" + argIndex;
    }

    public static int distinctCallSites(List<CodeParser.DataFlowRelation> relations, String sinkSimpleName) {
        if (relations == null || sinkSimpleName == null || sinkSimpleName.isEmpty()) {
            return 0;
        }
        String suffix = "." + sinkSimpleName + "(";
        String suffixNoParen = "." + sinkSimpleName;
        String bare = sinkSimpleName + "(";
        Set<Integer> lines = new LinkedHashSet<Integer>();
        for (CodeParser.DataFlowRelation relation : relations) {
            if (relation == null || relation.getArgIndex() < 0) {
                continue;
            }
            String target = relation.getTargetVariable() == null
                    ? ""
                    : relation.getTargetVariable().trim().replace("[method]", "");
            boolean matched = target.contains(suffix)
                    || target.endsWith(suffixNoParen)
                    || (target.indexOf('.') < 0 && target.startsWith(bare));
            if (matched) {
                lines.add(Integer.valueOf(relation.getLine()));
            }
        }
        return lines.size();
    }

    public static boolean multipleCallSites(List<CodeParser.DataFlowRelation> relations, String sinkSimpleName) {
        return distinctCallSites(relations, sinkSimpleName) > 1;
    }
}
