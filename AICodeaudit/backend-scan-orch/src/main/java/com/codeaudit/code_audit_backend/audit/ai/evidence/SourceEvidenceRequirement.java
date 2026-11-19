package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;

@Data
public class SourceEvidenceRequirement {
    public static final String VERSION = "claim-source-requirement/2";
    private String version = VERSION;
    private String targetId;
    private String file;
    private String methodName;
    private Integer anchorLine;
    private String sourceSha256;
    private SourceEvidenceBundle.Range requiredRange;
    private String resolution = "UNRESOLVED";
    private String reasonCode;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private String rangeKind;

    boolean declarationRange() {
        return VERSION.equals(version) && "DECLARATION".equals(rangeKind) && methodName == null;
    }

    public boolean coveredBy(SourceEvidenceBundle evidence) {
        if (!(VERSION.equals(version) || "claim-source-requirement/1".equals(version))
                || rangeKind != null && !declarationRange() || !"RESOLVED".equals(resolution) || !validRange(requiredRange)
                || evidence == null || file == null || !file.equals(evidence.getFile())
                || sourceSha256 == null || !sourceSha256.equals(evidence.getSourceSha256())
                || evidence.isTruncated() || !"FOUND".equals(evidence.getResolution())
                || !("METHOD_COMPLETE".equals(evidence.getExtent()) || "FILE_COMPLETE".equals(evidence.getExtent())
                || declarationRange() && "WINDOW".equals(evidence.getExtent()))) {
            return false;
        }
        SourceEvidenceBundle.Range delivered = evidence.getDeliveredRange();
        return validRange(delivered) && compare(delivered.getStartLine(), delivered.getStartColumn(),
                requiredRange.getStartLine(), requiredRange.getStartColumn()) <= 0
                && compare(delivered.getEndLine(), delivered.getEndColumnExclusive(),
                requiredRange.getEndLine(), requiredRange.getEndColumnExclusive()) >= 0;
    }

    public static boolean validRange(SourceEvidenceBundle.Range range) {
        return range != null && range.getStartLine() > 0 && range.getStartColumn() > 0
                && range.getEndLine() > 0 && range.getEndColumnExclusive() > 0
                && compare(range.getStartLine(), range.getStartColumn(), range.getEndLine(), range.getEndColumnExclusive()) < 0;
    }

    private static int compare(int firstLine, int firstColumn, int secondLine, int secondColumn) {
        int lines = Integer.compare(firstLine, secondLine);
        return lines == 0 ? Integer.compare(firstColumn, secondColumn) : lines;
    }
}
