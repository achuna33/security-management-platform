package com.codeaudit.code_audit_backend.audit.cpg.taint;

/**
 * Field / collection / return-slot aliases the default engine cannot prove
 * object-sensitively. Those flows may stay tainted for recall but must not
 * become authoritative {@code PROVEN}.
 */
public final class TaintAliasUncertainty {

    private TaintAliasUncertainty() {
    }

    public static boolean isUncertainAlias(String expression) {
        if (expression == null) {
            return false;
        }
        String text = expression.trim().replace("[method]", "");
        if (text.isEmpty() || text.indexOf('(') >= 0) {
            return false;
        }
        if (text.indexOf('[') >= 0) {
            return true;
        }
        int dot = text.lastIndexOf('.');
        if (dot <= 0 || dot >= text.length() - 1) {
            return false;
        }
        char owner = text.charAt(0);
        char member = text.charAt(dot + 1);
        return Character.isLowerCase(owner) && Character.isLowerCase(member);
    }
}
