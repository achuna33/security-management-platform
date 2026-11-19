package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import java.util.*;
import java.util.regex.*;

public final class EntryFlowExtractor {
    private static final int MAX_FLOWS = 50;
    private static final int MAX_STEPS_PER_FLOW = 12;
    private static final int MAX_FACTS_PER_STEP = 80;
    private static final int MAX_SOURCE_STEPS = 4096;
    private static final Pattern SQL_RESOURCE = Pattern.compile(
            "(?i)\\b(FROM|JOIN|UPDATE|INTO)\\s+([A-Za-z_][\\w.]*)");
    private static final Pattern DATA_CALL = Pattern.compile(
            "([A-Za-z_$][\\w$]*(?:(?:\\.|->|::)[A-Za-z_$][\\w$]*)*)\\s*(?:\\.|->|::)\\s*"
                    + "(find\\w*|get\\w*|load\\w*|select\\w*|query\\w*|filter|where|save\\w*|create\\w*|"
                    + "insert\\w*|update\\w*|delete\\w*|remove\\w*|increment|decrement|execute\\w*|"
                    + "publish\\w*|send\\w*|charge\\w*|refund\\w*)\\s*\\(", Pattern.CASE_INSENSITIVE);
    private static final Pattern STATE_WRITE = Pattern.compile(
            "(?i)(?:\\.set(?:Status|State|Step)\\s*\\([^;\\r\\n]{0,120}|"
                    + "\\b(?:status|state|step|amount|quantity|balance|version)\\s*(?:=(?!=)|\\+=|-=)[^;\\r\\n]{0,120})");
    private static final Pattern CONDITION = Pattern.compile("\\b(?:if|while|switch|case|assert)\\b[^\\r\\n]{0,160}");
    private static final Pattern PRIMITIVE = Pattern.compile(
            "(?i)@Transactional\\b|@Version\\b|synchronized\\b|for\\s+update|\\block\\s*\\(|"
                    + "\\batomic\\b|compareAndSet|select_for_update|idempotency[_-]?key|on\\s+conflict|unique\\b");

    public static final class FlowFact {
        public final String kind;
        public final String text;
        public final String file;
        public final int line;

        FlowFact(String kind, String text, String file, int line) {
            this.kind = kind;
            this.text = text;
            this.file = file;
            this.line = line;
        }
    }

    public static final class FlowStep {
        public final EntryRecord entry;
        public final String extent;
        public final String sourceResolution;
        public final List<FlowFact> facts;
        public final List<String> debts;

        FlowStep(EntryRecord entry, SourceEvidenceBundle bundle, List<FlowFact> facts, List<String> debts) {
            this.entry = entry;
            this.extent = bundle.getExtent();
            this.sourceResolution = bundle.getResolution();
            this.facts = facts;
            this.debts = debts;
        }
    }

    public static final class FlowUnit {
        public final String resource;
        public final String logicalId;
        public final List<FlowStep> steps = new ArrayList<FlowStep>();
        public final List<String> debts = new ArrayList<String>();
        public final String relationship = "CANDIDATE_SHARED_RESOURCE_NOT_PROVEN_SEQUENCE";

        FlowUnit(String resource, int shard) {
            this.resource = resource;
            this.logicalId = "flow:" + AuditRunContext.digest(Arrays.asList("resource-flow/2", resource, shard));
        }
    }

    public static final class Extraction {
        public final List<FlowUnit> flows = new ArrayList<FlowUnit>();
        public final List<FlowStep> sourceSteps = new ArrayList<FlowStep>();
        public final List<String> debts = new ArrayList<String>();
        public int examinedEntries;
        public int entriesWithoutObservedResource;
    }

    private EntryFlowExtractor() {
    }

    public static List<FlowUnit> extract(ProjectArchiveSession session, List<EntryRecord> entries) {
        return extractWithDebts(session, entries).flows;
    }

    public static Extraction extractWithDebts(ProjectArchiveSession session, List<EntryRecord> entries) {
        Extraction extraction = new Extraction();
        if (session == null || !session.isZipReady() || entries == null) {
            extraction.debts.add("FLOW_SOURCE_UNAVAILABLE");
            return extraction;
        }
        Map<String, List<FlowStep>> grouped = new LinkedHashMap<String, List<FlowStep>>();
        Map<String, SourceEvidenceBundle> sources = new HashMap<String, SourceEvidenceBundle>();
        for (EntryRecord entry : entries) {
            extraction.examinedEntries++;
            if (entry == null || entry.getFilePath() == null || entry.getMethodName() == null) {
                extraction.debts.add("FLOW_ENTRY_LOCATION_UNRESOLVED");
                continue;
            }
            try {
                String locationKey = com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext.digest(
                        Arrays.asList(entry.getFilePath(), entry.getMethodName(), entry.getLine()));
                SourceEvidenceBundle bundle = sources.get(locationKey);
                if (bundle == null) {
                    bundle = sourceFor(session, entry);
                    if (sources.size() < 1024) sources.put(locationKey, bundle);
                }
                List<String> debts = new ArrayList<String>();
                if (!"FOUND".equals(bundle.getResolution()) || bundle.getContent() == null) {
                    extraction.debts.add("FLOW_SOURCE_UNRESOLVED:" + entry.getLogicalId());
                    continue;
                }
                if (!"METHOD_COMPLETE".equals(bundle.getExtent()) || bundle.isTruncated()) {
                    debts.add("STEP_BODY_PARTIAL");
                }
                List<FlowFact> facts = new ArrayList<FlowFact>();
                Set<String> resources = new LinkedHashSet<String>();
                String source = bundle.getContent();
                int startLine = bundle.getExtractedRange().getStartLine();
                collect(source, SQL_RESOURCE, "OBSERVED_SQL_RESOURCE", entry, startLine, facts, debts, match ->
                        "sql:" + match.group(2), resources);
                collect(source, DATA_CALL, "OBSERVED_DATA_OR_SIDE_EFFECT_CALL", entry, startLine, facts, debts, match ->
                        Arrays.asList("getStatus", "getState", "getStep", "getBalance", "getAmount", "getQuantity")
                                .contains(match.group(2)) ? null : "receiver:" + entry.getFilePath() + "#" + String.valueOf(entry.getClassName())
                                + "#" + match.group(1), resources);
                collect(source, STATE_WRITE, "OBSERVED_FIELD_OR_STATE_ASSIGNMENT", entry, startLine, facts, debts, null, null);
                collect(source, CONDITION, "OBSERVED_CONDITION", entry, startLine, facts, debts, null, null);
                collect(source, PRIMITIVE, "OBSERVED_CONTROL_PRIMITIVE", entry, startLine, facts, debts, null, null);
                debts.add("RESOURCE_AND_POLICY_BINDING_REQUIRES_EVIDENCE");
                FlowStep step = new FlowStep(entry, bundle, facts, debts);
                if (extraction.sourceSteps.size() < MAX_SOURCE_STEPS) extraction.sourceSteps.add(step);
                else extraction.debts.add("FLOW_SOURCE_STEP_LIMIT:" + entry.getLogicalId());
                if (resources.isEmpty()) {
                    if (facts.isEmpty()) {
                        extraction.entriesWithoutObservedResource++;
                        extraction.debts.add("NO_RESOURCE_FACTS_OBSERVED:" + entry.getLogicalId());
                        continue;
                    }
                    resources.add("unresolved:" + entry.getLogicalId());
                }
                for (String resource : resources) {
                    if (!grouped.containsKey(resource) && grouped.size() >= MAX_FLOWS) {
                        extraction.debts.add("FLOW_RESOURCE_LIMIT:" + entry.getLogicalId());
                        continue;
                    }
                    grouped.computeIfAbsent(resource, ignored -> new ArrayList<FlowStep>()).add(step);
                }
            } catch (RuntimeException exception) {
                extraction.debts.add("FLOW_EXTRACTION_ERROR:" + entry.getLogicalId());
            }
        }
        for (Map.Entry<String, List<FlowStep>> group : grouped.entrySet()) {
            for (int offset = 0; offset < group.getValue().size(); offset += MAX_STEPS_PER_FLOW) {
                if (extraction.flows.size() >= MAX_FLOWS) {
                    extraction.debts.add("FLOW_SHARD_LIMIT:" + group.getKey());
                    break;
                }
                FlowUnit unit = new FlowUnit(group.getKey(), offset / MAX_STEPS_PER_FLOW);
                unit.steps.addAll(group.getValue().subList(offset, Math.min(offset + MAX_STEPS_PER_FLOW, group.getValue().size())));
                unit.debts.add("FLOW_RELATIONSHIP_AND_ORDER_UNRESOLVED");
                if (group.getValue().size() > MAX_STEPS_PER_FLOW) {
                    unit.debts.add("FLOW_CROSS_SHARD_RELATIONSHIPS:" + group.getValue().size());
                }
                extraction.flows.add(unit);
            }
        }
        return extraction;
    }

    private static SourceEvidenceBundle sourceFor(ProjectArchiveSession session, EntryRecord entry) {
        if (entry.getMethodName() != null && !entry.getMethodName().trim().isEmpty()) {
            SourceEvidenceBundle method = session.readEntryMethod(entry.getFilePath(), entry.getMethodName(),
                    entry.getLine() > 0 ? entry.getLine() : null, 24000);
            if (!"FOUND".equals(method.getResolution()) && "NOT_FOUND".equals(method.getResolution())) {
                method = session.readEntryMethod(entry.getFilePath(), entry.getMethodName(), null, 24000);
            }
            if ("FOUND".equals(method.getResolution())) {
                return method;
            }
        }
        return session.readEntryRange(entry.getFilePath(), Math.max(1, entry.getLine() - 3), 1,
                Math.max(1, entry.getLine()) + 120, 24000);
    }

    private interface ResourceAnchor {
        String anchor(Matcher match);
    }

    private static void collect(String source, Pattern pattern, String kind, EntryRecord entry,
            int startLine, List<FlowFact> facts, List<String> debts, ResourceAnchor anchor, Set<String> resources) {
        Matcher matcher = pattern.matcher(source);
        while (matcher.find()) {
            if (facts.size() >= MAX_FACTS_PER_STEP) {
                if (!debts.contains("FLOW_FACT_LIMIT")) {
                    debts.add("FLOW_FACT_LIMIT");
                }
                break;
            }
            int line = startLine;
            for (int position = 0; position < matcher.start(); position++) {
                if (source.charAt(position) == '\n') {
                    line++;
                }
            }
            facts.add(new FlowFact(kind, matcher.group(), entry.getFilePath(), line));
            if (anchor != null && resources != null) {
                String resource = anchor.anchor(matcher);
                if (resource != null) {
                    resources.add(resource);
                }
            }
        }
    }
}
