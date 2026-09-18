package com.codeaudit.code_audit_backend.audit.ai.rag;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class RagTextTokenizer {

    private RagTextTokenizer() {
    }

    static List<String> tokenize(String text) {
        List<String> tokens = new ArrayList<String>();
        if (text == null || text.isEmpty()) {
            return tokens;
        }
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                current.append(Character.toLowerCase(c));
            } else {
                flush(current, tokens);
            }
        }
        flush(current, tokens);
        return tokens;
    }

    static Set<String> uniqueTokens(String text) {
        return new LinkedHashSet<String>(tokenize(text));
    }

    static List<String> chunk(String text, int size, int overlap) {
        List<String> chunks = new ArrayList<String>();
        if (text == null || text.trim().isEmpty()) {
            return chunks;
        }
        String normalized = text.replace("\r\n", "\n");
        int step = Math.max(1, size - Math.max(0, overlap));
        for (int start = 0; start < normalized.length(); start += step) {
            int end = Math.min(normalized.length(), start + size);
            String piece = normalized.substring(start, end).trim();
            if (!piece.isEmpty()) {
                chunks.add(piece);
            }
            if (end >= normalized.length()) {
                break;
            }
        }
        return chunks;
    }

    private static void flush(StringBuilder current, List<String> tokens) {
        if (current.length() >= 2) {
            tokens.add(current.toString().toLowerCase(Locale.ROOT));
        }
        current.setLength(0);
    }
}
