package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Rule-scoped local Sink contract.  A call is never treated as a Sink merely
 * because its argument is tainted; it must first match this rule's pattern.
 */
public final class TaintSinkSpec {

    public static final int RECEIVER_INDEX = -1;

    private final Long ruleId;
    private final String sinkPattern;
    private final String sanitizerPattern;
    private final String sinkLogicalId;

    public TaintSinkSpec(Long ruleId,
                         String sinkPattern,
                         String sanitizerPattern,
                         String sinkLogicalId) {
        this.ruleId = ruleId;
        this.sinkPattern = sinkPattern != null ? sinkPattern : "";
        this.sanitizerPattern = sanitizerPattern != null ? sanitizerPattern : "";
        this.sinkLogicalId = sinkLogicalId != null ? sinkLogicalId : "";
    }

    public Long getRuleId() {
        return ruleId;
    }

    public String getSinkPattern() {
        return sinkPattern;
    }

    public String getSanitizerPattern() {
        return sanitizerPattern;
    }

    public String getSinkLogicalId() {
        return sinkLogicalId;
    }

    public TaintSinkSpec forCandidate(String candidateSinkLogicalId) {
        return new TaintSinkSpec(ruleId, sinkPattern, sanitizerPattern, candidateSinkLogicalId);
    }

    public Set<Integer> dangerousArgumentIndices(String sinkId) {
        String normalized = ((sinkId != null ? sinkId : sinkLogicalId) + " " + sinkPattern)
                .toLowerCase(Locale.ROOT)
                .replace("\\", "");
        if (normalized.isEmpty()) {
            return Collections.emptySet();
        }
        if (normalized.contains("processbuilder.start")
                || normalized.contains("objectinputstream.readobject")
                || normalized.contains("xmldecoder.readobject")) {
            Set<Integer> indices = new LinkedHashSet<Integer>();
            indices.add(Integer.valueOf(RECEIVER_INDEX));
            return indices;
        }
        if (TaintSinkArgumentPolicy.requiresSqlTextArgument(normalized)
                || normalized.contains("runtime.exec")
                || normalized.contains("processbuilder.<init>")
                || normalized.contains("fileinputstream")
                || normalized.contains("fileoutputstream")
                || normalized.contains("filewriter")
                || normalized.contains("randomaccessfile")
                || normalized.contains("java.io.file.<init>")
                || normalized.contains("paths.get")
                || normalized.contains("files.read")
                || normalized.contains("files.write")
                || normalized.contains("filesystemresource")
                || normalized.contains("sendredirect")
                || normalized.contains("transferto")
                || normalized.contains("yaml.load")
                || normalized.contains("fastjson.json.parse")
                || normalized.contains("xstream.fromxml")
                || normalized.contains("initialcontext.lookup")
                || normalized.contains("printwriter.print")
                || normalized.contains("writer.write")) {
            Set<Integer> indices = new LinkedHashSet<Integer>();
            indices.add(Integer.valueOf(0));
            return indices;
        }
        return Collections.emptySet();
    }

    public boolean hasSinkPattern() {
        return !sinkPattern.trim().isEmpty();
    }
}
