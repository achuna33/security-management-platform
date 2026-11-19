package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Data
public class SourceEvidenceBundle {
    private int contractVersion = 2;
    private String kind = "source_evidence";
    private String artifactRef;
    private Long snapshotId;
    private String file;
    private String sourceSha256;
    private String evidenceId;
    private String deliveryReceiptId;
    private String deliveredSha256;
    private String extractorVersion = "archive-range/2";
    private String resolution;
    private String extent = "UNKNOWN";
    private Range extractedRange;
    private Range resolvedMethodRange;
    private Range deliveredRange;
    private int totalLines;
    private boolean truncated;
    private Integer nextLine;
    private Integer nextColumn;
    private String content;
    private String reasonCode;

    public static SourceEvidenceBundle unverifiedContent(String artifactRef, String file, String content) {
        SourceEvidenceBundle result = failure(artifactRef, file, content == null || content.isEmpty() ? "NOT_FOUND" : "FOUND",
                "LEGACY_CONTENT_BOUNDARY_UNPROVEN");
        result.setContent(content);
        result.setExtent(content == null || content.isEmpty() ? "UNKNOWN" : "WINDOW");
        return result;
    }

    public SourceEvidenceBundle withoutDelivery() {
        SourceEvidenceBundle result = new SourceEvidenceBundle();
        result.setArtifactRef(artifactRef); result.setSnapshotId(snapshotId); result.setFile(file);
        result.setSourceSha256(sourceSha256); result.setEvidenceId(evidenceId);
        result.setExtractorVersion(extractorVersion); result.setResolution(resolution); result.setExtent(extent);
        result.setExtractedRange(extractedRange); result.setResolvedMethodRange(resolvedMethodRange);
        result.setTotalLines(totalLines); result.setTruncated(true); result.setReasonCode("FRAME_DELIVERY_CHANGED");
        return result;
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Range {
        private int startLine;
        private int startColumn;
        private int endLine;
        private int endColumnExclusive;
    }

    public static SourceEvidenceBundle failure(String artifactRef, String file, String resolution, String reason) {
        SourceEvidenceBundle result = new SourceEvidenceBundle();
        result.setArtifactRef(artifactRef);
        result.setFile(file);
        result.setResolution(resolution);
        result.setReasonCode(reason);
        return result;
    }

    public static SourceEvidenceBundle fromSource(String artifactRef, String file, byte[] sourceBytes,
                                                  int startLine, int startColumn, int endLine, int maxChars) {
        if (sourceBytes == null) return failure(artifactRef, file, "ERROR", "INVALID_UTF8_SOURCE");
        String source;
        try {
            source = StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(sourceBytes)).toString();
        } catch (java.nio.charset.CharacterCodingException exception) {
            return failure(artifactRef, file, "ERROR", "INVALID_UTF8_SOURCE");
        }
        String[] lines = source.split("\n", -1);
        if (startLine < 1 || startLine > lines.length || startColumn < 1
                || startColumn > lines[startLine - 1].length() + 1 || endLine < startLine || maxChars < 1) {
            return failure(artifactRef, file, "ERROR", "INVALID_RANGE");
        }
        int offset = 0;
        for (int index = 0; index < startLine - 1; index++) {
            offset += lines[index].length() + 1;
        }
        offset += startColumn - 1;
        if (offset > 0 && offset < source.length() && Character.isLowSurrogate(source.charAt(offset))
                && Character.isHighSurrogate(source.charAt(offset - 1))) {
            return failure(artifactRef, file, "ERROR", "INVALID_CHARACTER_BOUNDARY");
        }
        int endOffset = offset - startColumn + 1;
        int boundedEnd = Math.min(endLine, lines.length);
        for (int index = startLine - 1; index < boundedEnd; index++) {
            endOffset += lines[index].length();
            if (index < lines.length - 1) {
                endOffset++;
            }
        }
        String selected = source.substring(offset, endOffset);
        SourceEvidenceBundle result = new SourceEvidenceBundle();
        result.setArtifactRef(artifactRef);
        result.setFile(file);
        result.setSourceSha256(sha256(sourceBytes));
        result.setResolution("FOUND");
        result.setExtent(offset == 0 && endOffset == source.length() ? "FILE_COMPLETE" : "WINDOW");
        result.setTotalLines(lines.length);
        result.setExtractedRange(range(startLine, startColumn, selected));
        result.setEvidenceId(sha256((artifactRef + "|" + file + "|" + result.getSourceSha256()
                + "|" + offset + "|" + endOffset).getBytes(StandardCharsets.UTF_8)));
        result.setContent(selected);
        result.updateDelivery(startLine, startColumn);
        result.limitContent(maxChars);
        if (!result.isTruncated() && endOffset < source.length()) {
            result.setNextLine(result.getDeliveredRange().getEndLine());
            result.setNextColumn(result.getDeliveredRange().getEndColumnExclusive());
        }
        return result;
    }

    public static SourceEvidenceBundle fromByteRange(String artifactRef, String file, byte[] bytes,
            int byteStart, int byteEndExclusive, int maxChars) {
        if (bytes == null || byteStart < 0 || byteEndExclusive <= byteStart || byteEndExclusive > bytes.length || maxChars < 1) {
            return failure(artifactRef, file, "ERROR", "INVALID_BYTE_RANGE");
        }
        try {
            java.nio.charset.CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT);
            String source = decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString();
            String prefix = decoder.reset().decode(java.nio.ByteBuffer.wrap(bytes, 0, byteStart)).toString();
            String selected = decoder.reset().decode(java.nio.ByteBuffer.wrap(bytes, byteStart, byteEndExclusive - byteStart)).toString();
            Range prefixRange = range(1, 1, prefix);
            SourceEvidenceBundle result = new SourceEvidenceBundle();
            result.setArtifactRef(artifactRef);
            result.setFile(file);
            result.setSourceSha256(sha256(bytes));
            result.setResolution("FOUND");
            result.setTotalLines(source.split("\n", -1).length);
            result.setExtractedRange(range(prefixRange.getEndLine(), prefixRange.getEndColumnExclusive(), selected));
            result.setEvidenceId(sha256((artifactRef + "|" + file + "|" + result.getSourceSha256()
                    + "|bytes|" + byteStart + "|" + byteEndExclusive).getBytes(StandardCharsets.UTF_8)));
            result.setContent(selected);
            result.updateDelivery(prefixRange.getEndLine(), prefixRange.getEndColumnExclusive());
            result.limitContent(Math.min(maxChars, 24000));
            return result;
        } catch (java.nio.charset.CharacterCodingException exception) {
            return failure(artifactRef, file, "ERROR", "INVALID_UTF8_OR_CHARACTER_BOUNDARY");
        }
    }

    public void limitContent(int maxChars) {
        if (content == null || maxChars < 0 || content.length() <= maxChars) {
            return;
        }
        int bounded = maxChars;
        if (bounded > 0 && Character.isHighSurrogate(content.charAt(bounded - 1))) {
            bounded--;
        }
        content = content.substring(0, bounded);
        truncated = true;
        updateDelivery(extractedRange.getStartLine(), extractedRange.getStartColumn());
        nextLine = deliveredRange.getEndLine();
        nextColumn = deliveredRange.getEndColumnExclusive();
    }

    private void updateDelivery(int startLine, int startColumn) {
        deliveredRange = range(startLine, startColumn, content);
        deliveredSha256 = sha256(content.getBytes(StandardCharsets.UTF_8));
        deliveryReceiptId = sha256((evidenceId + "|" + deliveredSha256).getBytes(StandardCharsets.UTF_8));
    }

    private static Range range(int startLine, int startColumn, String text) {
        int endLine = startLine;
        int endColumn = startColumn;
        for (int index = 0; index < text.length(); index++) {
            if (text.charAt(index) == '\n') {
                endLine++;
                endColumn = 1;
            } else {
                endColumn++;
            }
        }
        return new Range(startLine, startColumn, endLine, endColumn);
    }

    public static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder result = new StringBuilder();
            for (byte value : digest) {
                result.append(String.format("%02x", value & 0xff));
            }
            return result.toString();
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
