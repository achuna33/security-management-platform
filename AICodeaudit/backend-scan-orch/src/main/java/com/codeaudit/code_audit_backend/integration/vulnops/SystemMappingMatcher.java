package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsSystemListItem;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;

@Component
public class SystemMappingMatcher {

    public static final int THRESHOLD_SUGGEST = 70;
    public static final int THRESHOLD_AUTO = 90;

    public Optional<MatchResult> bestMatch(
            String systemName,
            String businessLine,
            String systemOwner,
            List<VulnOpsSystemListItem> candidates) {
        return candidates.stream()
                .map(candidate -> score(systemName, businessLine, systemOwner, candidate))
                .filter(result -> result.score >= THRESHOLD_SUGGEST)
                .max(Comparator.comparingInt(MatchResult::getScore));
    }

    public MatchResult score(
            String systemName,
            String businessLine,
            String systemOwner,
            VulnOpsSystemListItem candidate) {
        int score = 0;
        StringBuilder basis = new StringBuilder();

        int nameScore = scoreName(systemName, candidate.getSystemName());
        score += nameScore;
        if (nameScore >= 50) {
            basis.append("name");
        } else if (nameScore > 0) {
            basis.append("name~");
        }

        int lineScore = scoreExact(businessLine, candidate.getBusinessLine(), 30, 10);
        score += lineScore;
        if (lineScore >= 30) {
            appendBasis(basis, "businessLine");
        } else if (lineScore > 0) {
            appendBasis(basis, "businessLine~");
        }

        int ownerScore = scoreExact(systemOwner, candidate.getSystemOwner(), 15, 5);
        score += ownerScore;
        if (ownerScore >= 15) {
            appendBasis(basis, "owner");
        } else if (ownerScore > 0) {
            appendBasis(basis, "owner~");
        }

        if (candidate.getSastSystemId() != null) {
            score = 0;
            basis.setLength(0);
            basis.append("occupied");
        }

        return new MatchResult(candidate, score, basis.toString());
    }

    static String normalize(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        return value.trim().toLowerCase().replaceAll("\\s+", " ");
    }

    private int scoreName(String left, String right) {
        String a = normalize(left);
        String b = normalize(right);
        if (a.isEmpty() || b.isEmpty()) {
            return 0;
        }
        if (a.equals(b)) {
            return 50;
        }
        if (a.contains(b) || b.contains(a)) {
            return 20;
        }
        return 0;
    }

    private int scoreExact(String left, String right, int exactScore, int partialScore) {
        String a = normalize(left);
        String b = normalize(right);
        if (a.isEmpty() || b.isEmpty()) {
            return 0;
        }
        if (a.equals(b)) {
            return exactScore;
        }
        if (a.contains(b) || b.contains(a)) {
            return partialScore;
        }
        return 0;
    }

    private void appendBasis(StringBuilder basis, String part) {
        if (basis.length() > 0) {
            basis.append('+');
        }
        basis.append(part);
    }

    public static class MatchResult {
        private final VulnOpsSystemListItem candidate;
        private final int score;
        private final String basis;

        public MatchResult(VulnOpsSystemListItem candidate, int score, String basis) {
            this.candidate = candidate;
            this.score = score;
            this.basis = basis;
        }

        public VulnOpsSystemListItem getCandidate() {
            return candidate;
        }

        public int getScore() {
            return score;
        }

        public String getBasis() {
            return basis;
        }
    }
}
