package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * Pi 风格只读工具：read / grep / find / submit_findings。无 bash、无写盘。
 */
public final class PiAgentTools {

    public static final String READ = "read";
    public static final String GREP = "grep";
    public static final String FIND = "find";
    static final String AUDIT_PASS = "audit_pass";
    public static final String SUBMIT = "submit_findings";

    /** Stable pass identifiers shared by the skill, tool schema and Web contract. */
    private static final String[] AUDIT_PASS_IDS = {
            "inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries",
            "business-state", "configuration-deployment", "sinks-callers", "independent-review"
    };
    private static final String[] SCOPE_DIMENSIONS = {
            "entries", "branches", "sinks", "callers"
    };

    /**
     * Semantic dimensions which each pass is expected to explicitly close.
     * An empty array is meaningful ("reviewed and none were found"); an absent
     * dimension is not, because it is indistinguishable from an unvisited
     * queue.  Keep this mapping local to the runtime so the receipt gate and
     * the prompt/tool contract share one source of truth.
     */
    private static final Map<String, String[]> REQUIRED_SCOPE_DIMENSIONS =
            requiredScopeDimensions();

    private static final int MAX_FIND = 80;
    private static final int MAX_GREP = 30;
    private static final int MAX_GREP_LINE = 240;
    private static final int DEFAULT_READ_LINES = 180;
    private static final int MAX_READ_LINES = 1000;
    private static final int MAX_FIND_PAGE = 500;
    private static final int MAX_GREP_PAGE = 200;
    /** Keep paged search results below PiAgentLoop's 12k tool-message clip. */
    private static final int MAX_SEARCH_OUTPUT_CHARS = 10000;
    private static final long MAX_ARTIFACT_BYTES = 16L * 1024L * 1024L;
    private static final int MAX_ARCHIVE_DEPTH = 3;
    private static final int MAX_ARCHIVE_ENTRIES = 50000;
    /** Default per-scan budget for the walk replay cache (128 MiB). */
    private static final long DEFAULT_WALK_CACHE_BYTES = 128L * 1024L * 1024L;
    /** Per-scan memoized decompilations: entry cap keeps memory bounded. */
    private static final int MAX_DECOMPILED_CACHE_ENTRIES = 256;
    /** Skill/playbook documents are contracts, not target snippets; do not cut
     * their required output schema at the source-file context limit. */
    private static final int MAX_SKILL_CHARS = 32768;

    /**
     * A checkpoint may contain more than one issue at the same source location.
     * Do not use the persistence fingerprint here: that fingerprint is
     * intentionally stable across line movement and is allowed to merge
     * semantically equivalent findings, while a live audit handoff must retain
     * independent sink/effect claims until the caller has reviewed them.
     */
    private static final int MAX_DEDUP_TEXT = 512;

    private final Path artifactPath;
    private final PiSkillCatalog catalog;
    private final int maxFileChars;
    private final int maxFindings;
    private List<UnifiedFinding> submitted;
    private Map<String, Object> auditSummary;
    /**
     * A PARTIAL submission made before the turn budget is exhausted is a
     * checkpoint, not a terminal result.  Keep it so a later submission (or a
     * budget-exhausted handoff) cannot lose findings already discovered.
     */
    private final List<UnifiedFinding> checkpointFindings = new ArrayList<UnifiedFinding>();
    private Map<String, Object> checkpointSummary;
    private final Set<String> discoveredFiles = new LinkedHashSet<String>();
    /** Archive containers seen while building the inventory (including nested ones). */
    private final Set<String> discoveredArchives = new LinkedHashSet<String>();
    /** Files that need a source/configuration review.  Images, fonts and
     * third-party bundles are inventory evidence, not callable units. */
    private final Set<String> reviewableFiles = new LinkedHashSet<String>();
    private final Set<String> fullyReadFiles = new LinkedHashSet<String>();
    private final Set<String> partialFiles = new LinkedHashSet<String>();
    private final Set<String> unreadFiles = new LinkedHashSet<String>();
    private final Map<String, String> excludedFiles = new LinkedHashMap<String, String>();
    private final Map<String, ReadCoverage> readCoverage = new HashMap<String, ReadCoverage>();
    private final Map<String, SearchCursor> findCursors = new HashMap<String, SearchCursor>();
    private final Map<String, SearchCursor> grepCursors = new HashMap<String, SearchCursor>();
    /** Every successful target operation gets a receipt id that the model must
     * reference from audit_pass.  This prevents a model from claiming a pass
     * solely by copying the stable pass names into reviewPasses. */
    private final Map<String, ToolReceipt> toolReceipts = new LinkedHashMap<String, ToolReceipt>();
    private final Map<String, PassReceipt> passReceipts = new LinkedHashMap<String, PassReceipt>();
    private int nextReceiptId;
    private boolean findCalled;
    private boolean rootFindComplete;
    private boolean traversalTruncated;
    private boolean coverageTruncated;
    /** Finding locations must be backed by a source range returned by read. */
    private boolean findingEvidenceComplete = true;
    /** Semantic counter claims are closed only when pass scopes back them. */
    private boolean semanticScopeComplete = true;
    /** Losses while opening/traversing archives must remain visible as debt. */
    private final Map<String, ArtifactCoverageDebt> artifactCoverageDebts =
            new LinkedHashMap<String, ArtifactCoverageDebt>();
    /** Replays recorded archive walks for later grep/find calls in this scan. */
    private final ArtifactWalkCache walkCache;
    /** Per-scan memoized CFR decompilations keyed by virtual member path. */
    private final Map<String, String> decompiledCache = new HashMap<String, String>();
    /** Test-visible count of CFR invocations issued by read(). */
    private int decompileInvocations;
    private boolean submissionNeedsContinuation;
    private boolean finalTurn;
    private boolean evidenceDeliveryTracking;
    private String lastRenderedRead;
    private SourceEvidenceBundle lastReadEvidence;

    public void enableEvidenceDeliveryTracking() { evidenceDeliveryTracking = true; }

    public List<SourceEvidenceBundle> sourceEvidenceForOutput(String output) {
        return output != null && output.equals(lastRenderedRead) && lastReadEvidence != null
                ? Collections.singletonList(lastReadEvidence) : Collections.<SourceEvidenceBundle>emptyList();
    }

    public void applyEvidenceDelivery(EvidenceDeliveryReport report) {
        if (!evidenceDeliveryTracking) return;
        for (ToolReceipt receipt : toolReceipts.values()) {
            if (READ.equals(receipt.kind)) {
                receipt.deliveryRetained = receipt.sourceReceiptId != null && report != null
                        && report.getFinalInputReceiptIds().contains(receipt.sourceReceiptId)
                        && report.getReceipts().containsKey(receipt.sourceReceiptId);
            }
        }
    }

    public Map<String, Object> summaryWithEvidenceDelivery(Map<String, Object> raw, EvidenceDeliveryReport report) {
        applyEvidenceDelivery(report);
        Map<String, Object> summary = reconcileSummaryForRuntime(raw == null
                ? AuditSummaryValidator.forcePartial(null, "Agent has not submitted a complete audit summary") : raw);
        summary.put("evidenceDelivery", com.alibaba.fastjson2.JSON.toJSON(report));
        if (auditSummary != null) auditSummary = summary;
        return summary;
    }

    private boolean passDeliveryRetained(PassReceipt pass) {
        if (!evidenceDeliveryTracking) return true;
        for (String receiptId : pass.receiptIds) {
            ToolReceipt receipt = toolReceipts.get(receiptId);
            if (receipt == null || !receipt.deliveryRetained) return false;
        }
        return true;
    }

    private boolean hasSourceDeliveryDebt() {
        if (!evidenceDeliveryTracking) return false;
        for (ToolReceipt receipt : toolReceipts.values()) {
            if (READ.equals(receipt.kind) && !receipt.deliveryRetained) return true;
        }
        return false;
    }

    PiAgentTools(Path artifactPath, PiSkillCatalog catalog, int maxFileChars, int maxFindings) {
        this(artifactPath, catalog, maxFileChars, maxFindings, DEFAULT_WALK_CACHE_BYTES);
    }

    PiAgentTools(Path artifactPath, PiSkillCatalog catalog, int maxFileChars, int maxFindings,
                 long walkCacheBytes) {
        this.artifactPath = artifactPath;
        this.catalog = catalog;
        this.maxFileChars = maxFileChars;
        this.maxFindings = maxFindings;
        this.walkCache = new ArtifactWalkCache(walkCacheBytes);
    }

    public static JSONArray definitions() {
        JSONArray tools = new JSONArray();
        tools.add(function(READ, "Read a skill file or a bounded target-file range. Continue when nextLine/nextOffset is returned.",
                objectProps(new String[]{"path"},
                        prop("path", "string", "Virtual path starting with /skills or /target"),
                        integerProp("startLine", "1-based line to start reading"),
                        integerProp("maxLines", "Maximum lines to return"),
                        integerProp("offset", "0-based character offset"),
                        integerProp("limit", "Maximum characters to return"))));
        tools.add(function(GREP, "Search file contents under /target. Regex, case-insensitive. "
                        + "Plain-text files match line by line; compiled .class members are matched "
                        + "against their constant-pool strings and reported as :const[i]: indexes, "
                        + "not source lines - search identifiers/literals (class names, SQL keywords, "
                        + "URLs), not Java syntax; follow hits with read for decompiled evidence.",
                objectProps(new String[]{"pattern"},
                        prop("pattern", "string", "Regex to search"),
                        prop("path", "string", "Optional /target subpath"),
                        prop("glob", "string", "Optional filename glob such as *.java"),
                        integerProp("offset", "Hit offset for pagination"),
                        integerProp("limit", "Maximum hits to return"))));
        tools.add(function(FIND, "List files under /target. Prefer this before mass-reading.",
                objectProps(new String[]{},
                        prop("path", "string", "Optional /target subpath"),
                        prop("glob", "string", "Optional glob such as **/*.jsp"),
                        integerProp("offset", "File offset for pagination"),
                        integerProp("limit", "Maximum files to return"))));
        tools.add(function(AUDIT_PASS,
                "Record a completed audit pass using receipt ids returned by find/grep/read."
                        + " The platform rejects paths or operations that were not actually observed.",
                auditPassParameters()));
        JSONObject submitParameters = objectProps(new String[]{"findings", "auditSummary"},
                findingsArrayProp(), auditSummaryProp());
        // submit_findings has a single, versioned envelope; keep the other
        // read-only tools permissive for provider compatibility.
        submitParameters.put("additionalProperties", Boolean.FALSE);
        tools.add(function(SUBMIT, "Finish the audit and persist findings. Call once when done.",
                submitParameters));
        return tools;
    }

    public boolean submitted() {
        return submitted != null;
    }

    public int maxFindings() {
        return Math.max(1, maxFindings);
    }

    /** CFR invocations issued by read() in this scan (test/telemetry hook). */
    int decompileInvocations() {
        return decompileInvocations;
    }

    public List<UnifiedFinding> findings() {
        return submitted;
    }

    public Map<String, Object> auditSummary() {
        return auditSummary;
    }

    /**
     * The last model turn is allowed to hand off an honest PARTIAL result.  On
     * earlier turns a model-declared COMPLETE result with unfinished tool
     * coverage is fed back into the conversation so it gets a chance to keep
     * reading instead of ending the scan after the first sink.
     */
    public void setFinalTurn(boolean value) {
        finalTurn = value;
    }

    public boolean submissionNeedsContinuation() {
        return submissionNeedsContinuation && !finalTurn;
    }

    public boolean hasCheckpoint() {
        return !checkpointFindings.isEmpty() || checkpointSummary != null;
    }

    /**
     * Turn-budget fallback: expose the best checkpoint as an honest PARTIAL
     * result instead of sending a bounded one-shot scan over the same artifact.
     */
    public void finalizeCheckpoint(String reason) {
        if (!hasCheckpoint()) {
            return;
        }
        JSONObject checkpoint = new JSONObject();
        if (checkpointSummary != null) {
            checkpoint.putAll(checkpointSummary);
        }
        attachPassLedger(checkpoint);
        Map<String, Object> summary = AuditSummaryValidator.forcePartial(
                checkpoint, StringUtils.hasText(reason) ? reason : "agent turn budget exhausted");
        submitted = new ArrayList<UnifiedFinding>(checkpointFindings);
        auditSummary = summary;
        submissionNeedsContinuation = false;
    }

    public void clearSubmissionForContinuation() {
        submitted = null;
        auditSummary = null;
        submissionNeedsContinuation = false;
    }

    /**
     * Re-open a terminal-looking submission when the provider delivered more
     * read/grep calls after it in the same parallel tool batch.  Returning at
     * the first submit call would discard those calls and let a model close an
     * audit before its own sibling coverage was observed.  Preserve the
     * already submitted rows as a checkpoint before asking for another turn.
     */
    public void reopenSubmittedForContinuation(String reason) {
        if (submitted != null) {
            List<UnifiedFinding> merged = mergeFindings(checkpointFindings, submitted);
            checkpointFindings.clear();
            checkpointFindings.addAll(merged);
            checkpointSummary = mergeSummaries(checkpointSummary, auditSummary);
        }
        submitted = null;
        auditSummary = null;
        submissionNeedsContinuation = true;
    }

    public String coverageContinuationMessage() {
        List<String> debt = new ArrayList<String>();
        if (!rootFindComplete) {
            debt.add("page an unfiltered find /target until no nextOffset remains");
        }
        if (!grepCursors.isEmpty()) {
            debt.add("finish paginating every truncated grep query");
        }
        if (!reviewableFiles.isEmpty() && !fullyReadFiles.containsAll(reviewableFiles)) {
            debt.add("read every reviewable target file to its end; continue after each NEXT marker");
        }
        if (traversalTruncated || coverageTruncated) {
            debt.add("resolve the artifact/read truncation or report it as PARTIAL");
        }
        if (!artifactCoverageDebts.isEmpty()) {
            debt.add("resolve archive coverage debt: " + join(new ArrayList<String>(artifactCoverageDebts.keySet()), ", "));
        }
        if (!findingEvidenceComplete) {
            debt.add("read every finding/evidence file range referenced by the submitted findings");
        }
        if (!semanticScopeComplete) {
            debt.add("declare and reconcile read-backed entry/branch/Sink/caller scope dimensions in audit_pass (empty reviewed ledgers are explicit)");
        }
        if (!allPassesComplete()) {
            debt.add("record audit_pass receipts for: " + join(missingPassIds(), ", "));
        }
        if (debt.isEmpty()) {
            debt.add("reconcile entry, branch, sink and caller coverage before submitting");
        }
        return "coverage is not complete; continue the audit before submitting COMPLETE: "
                + join(debt, "; ");
    }

    public boolean runtimeCoverageComplete() {
        return isRuntimeCoverageComplete();
    }

    public Map<String, Object> reconcileSummaryForRuntime(Map<String, Object> rawSummary) {
        JSONObject summary = new JSONObject();
        if (rawSummary != null) {
            summary.putAll(rawSummary);
        }
        attachPassLedger(summary);
        enforceRuntimeCoverage(summary);
        reconcileRuntimeCounts(summary);
        return AuditSummaryValidator.copy(summary);
    }

    public String execute(String name, String argumentsJson) {
        JSONObject args = parseArgs(argumentsJson);
        if (READ.equals(name)) {
            return read(args.getString("path"), args);
        }
        if (GREP.equals(name)) {
            return grep(args.getString("pattern"), args.getString("path"), args.getString("glob"), args);
        }
        if (FIND.equals(name)) {
            return find(args.getString("path"), args.getString("glob"), args);
        }
        if (AUDIT_PASS.equals(name)) {
            return auditPass(args);
        }
        if (SUBMIT.equals(name)) {
            return submit(args);
        }
        return "error: unknown tool " + name;
    }

    private String read(String path, JSONObject args) {
        lastRenderedRead = null; lastReadEvidence = null;
        if (PiSkillCatalog.isSkillPath(path)) {
            String body = catalog.readVirtual(path);
            return body == null ? "error: skill path not found: " + path : clip(body, MAX_SKILL_CHARS);
        }
        String relative = targetRelative(path);
        if (relative == null) {
            return "error: path must start with /skills or /target";
        }
        try {
            ArtifactBytes artifact = readArtifactBytes(relative);
            if (artifact == null) {
                return "error: file not found: /target/" + relative;
            }
            if (artifact.truncated) {
                coverageTruncated = true;
                partialFiles.add(relative);
                fullyReadFiles.remove(relative);
                recordArtifactCoverageDebt("artifact-truncated-" + safeDebtToken(relative),
                        "/target/" + relative,
                        "artifact member exceeds the maximum readable size",
                        "split the artifact or inspect the member with a larger bounded reader");
            }
            boolean classFile = relative.toLowerCase(Locale.ROOT).endsWith(".class");
            boolean classPreview = false;
            String text;
            if (classFile) {
                // The artifact is immutable per scan, so one CFR run per class
                // serves every later paginated read of the same member.
                text = decompiledCache.get(relative);
                if (text == null) {
                    decompileInvocations++;
                    text = FileUploadController.decompileClassFile(artifact.bytes, relative);
                    if (!artifact.truncated && decompiledCache.size() < MAX_DECOMPILED_CACHE_ENTRIES) {
                        decompiledCache.put(relative, text);
                    }
                }
                if (!StringUtils.hasText(text) || text.startsWith("// 反编译失败")
                        || text.startsWith("// 反编译成功，但没有输出结果")) {
                    text = AiMemSourceInventory.classPreview(relative, artifact.bytes);
                    classPreview = true;
                }
            } else {
                text = new String(artifact.bytes, StandardCharsets.UTF_8);
            }
            ReadSlice slice = sliceText(relative, text, args);
            String result = slice.output;
            boolean completeRead = !slice.output.contains("truncated=true")
                    && !artifact.truncated && !classPreview;
            if (artifact.truncated || classPreview) {
                coverageTruncated = true;
                partialFiles.add(relative);
                fullyReadFiles.remove(relative);
            } else {
                ReadCoverage coverage = readCoverage.get(relative);
                if (coverage == null) {
                    coverage = new ReadCoverage();
                    readCoverage.put(relative, coverage);
                }
                if (slice.longLineChunk) {
                    coverage.addLongLineChunk(slice.longLineNumber, slice.longLineStart,
                            slice.longLineEnd, slice.longLineLength, slice.totalLines);
                } else {
                    coverage.add(slice.startLine, slice.endLine, slice.totalLines);
                }
                if (coverage.complete()) {
                    fullyReadFiles.add(relative);
                    partialFiles.remove(relative);
                    unreadFiles.remove(relative);
                } else {
                    partialFiles.add(relative);
                    fullyReadFiles.remove(relative);
                }
            }
            String receiptId = recordToolReceipt("read", "/target/" + relative,
                    Collections.singletonList(relative), completeRead,
                    "lines=" + slice.startLine + "-" + slice.endLine
                            + "/" + slice.totalLines);
            SourceEvidenceBundle source = null;
            if (!classFile && !artifact.truncated && !slice.body.isEmpty()) {
                int byteStart = text.substring(0, slice.startOffset).getBytes(StandardCharsets.UTF_8).length;
                int byteEnd = byteStart + slice.body.getBytes(StandardCharsets.UTF_8).length;
                SourceEvidenceBundle candidate = SourceEvidenceBundle.fromByteRange(
                        artifactPath.toAbsolutePath().normalize().toString(), relative, artifact.bytes,
                        byteStart, byteEnd, Math.max(1, slice.body.length()));
                if ("FOUND".equals(candidate.getResolution()) && slice.body.equals(candidate.getContent())) {
                    candidate.setExtent(slice.startOffset == 0 && slice.body.length() == text.length() ? "FILE_COMPLETE" : "WINDOW");
                    source = candidate;
                }
            } else if (!classFile && !artifact.truncated && artifact.bytes.length == 0) {
                source = SourceEvidenceBundle.fromSource(artifactPath.toAbsolutePath().normalize().toString(), relative,
                        artifact.bytes, 1, 1, Integer.MAX_VALUE, 1);
            }
            ToolReceipt receipt = toolReceipts.get(receiptId);
            receipt.sourceReceiptId = source == null ? null : source.getDeliveryReceiptId();
            receipt.deliveryRetained = !evidenceDeliveryTracking;
            String rendered = addReceiptMarker(result, receiptId);
            if (source != null) {
                int newline = rendered.indexOf('\n');
                String marker = " sourceReceiptId=" + source.getDeliveryReceiptId();
                rendered = newline < 0 ? rendered + marker
                        : rendered.substring(0, newline) + marker + rendered.substring(newline);
            }
            lastRenderedRead = rendered; lastReadEvidence = source;
            return rendered;
        } catch (IOException e) {
            unreadFiles.add(relative);
            if (relative.contains("!/")) {
                recordArtifactCoverageDebt("archive-read-" + safeDebtToken(relative),
                        "/target/" + relative, "nested archive member could not be decoded: " + e.getMessage(),
                        "repair or extract the nested archive and rerun the audit");
            }
            return "error: " + e.getMessage();
        }
    }

    private String grep(String pattern, String path, String glob, JSONObject args) {
        if (!StringUtils.hasText(pattern)) {
            return "error: pattern required";
        }
        java.util.regex.Pattern compiled;
        try {
            compiled = java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.CASE_INSENSITIVE);
        } catch (Exception e) {
            return "error: invalid regex: " + e.getMessage();
        }
        String prefix = optionalTargetPrefix(path);
        List<String> hits = new ArrayList<String>();
        List<String> scannedPaths = new ArrayList<String>();
        try {
            walkArtifact(prefix, glob, true, new FileVisitor() {
                @Override
                public boolean visit(String relative, byte[] bytes) {
                    scannedPaths.add(relative);
                    MemberKind kind = classifyMember(bytes);
                    if (kind == MemberKind.CLASS) {
                        // Compiled bytecode carries no source lines; match the
                        // constant-pool strings so identifier/literal searches
                        // stay useful, and report constant indexes instead of
                        // fabricated line numbers.
                        List<String> constants = walkCache.classConstants(relative, bytes);
                        for (int i = 0; i < constants.size(); i++) {
                            String constant = constants.get(i);
                            if (compiled.matcher(constant).find()) {
                                hits.add("/target/" + relative + ":const[" + i + "]:"
                                        + clipGrepLine(constant));
                            }
                        }
                        return true;
                    }
                    if (kind == MemberKind.BINARY) {
                        // Binary members stay in the scanned inventory but
                        // cannot yield text matches.
                        return true;
                    }
                    String text = new String(bytes, StandardCharsets.UTF_8);
                    String[] lines = text.split("\n");
                    for (int i = 0; i < lines.length; i++) {
                        if (compiled.matcher(lines[i]).find()) {
                            hits.add("/target/" + relative + ":" + (i + 1) + ":"
                                    + clipGrepLine(lines[i]));
                        }
                    }
                    return true;
                }
            });
        } catch (IOException e) {
            recordArtifactCoverageDebt("artifact-traversal-" + safeDebtToken(String.valueOf(artifactPath)),
                    "/target", "artifact inventory could not be enumerated: " + e.getMessage(),
                    "repair or extract the uploaded artifact and rerun the audit");
            return "error: " + e.getMessage();
        }
        if (hits.isEmpty()) {
            boolean complete = !traversalTruncated && !coverageTruncated
                    && artifactCoverageDebts.isEmpty();
            String receiptId = recordToolReceipt("grep", defaultTargetPath(path),
                    scannedPaths, complete, "pattern=" + pattern + ";hits=0");
            return addReceiptMarker("(no matches)", receiptId);
        }
        int offset = nonNegative(args, "offset", 0);
        int limit = bounded(args, "limit", MAX_GREP_PAGE, 1, MAX_GREP_PAGE);
        int start = Math.min(offset, hits.size());
        int requestedEnd = Math.min(hits.size(), start + limit);
        SearchPage page = renderSearchPage("grep", hits, start, requestedEnd);
        int end = page.end;
        if (page.rowTruncated) {
            // Advance past a pathological row, but retain a sticky coverage
            // debt so an unaddressable search result cannot yield COMPLETE.
            coverageTruncated = true;
        }
        String cursorKey = searchKey(pattern, path, glob);
        SearchCursor cursor = grepCursors.get(cursorKey);
        if (cursor == null) {
            cursor = new SearchCursor();
            grepCursors.put(cursorKey, cursor);
        }
        if (offset == 0) {
            cursor.sequential = true;
            cursor.nextOffset = 0;
        } else if (offset != cursor.nextOffset) {
            cursor.sequential = false;
        }
        cursor.nextOffset = end;
        if (end < hits.size() || !cursor.sequential) {
            cursor.complete = false;
        } else {
            cursor.complete = true;
            grepCursors.remove(cursorKey);
        }
        List<String> receiptPaths = new ArrayList<String>();
        for (String hit : hits.subList(start, end)) {
            String target = hit.startsWith("/target/") ? hit.substring("/target/".length()) : hit;
            int colon = target.indexOf(':');
            receiptPaths.add(colon >= 0 ? target.substring(0, colon) : target);
        }
        String receiptId = recordToolReceipt("grep", defaultTargetPath(path), receiptPaths,
                cursor.complete && !traversalTruncated && !coverageTruncated
                        && artifactCoverageDebts.isEmpty(),
                "pattern=" + pattern + ";hits=" + hits.size() + ";page=" + start + "-" + end);
        return addReceiptMarker(page.output, receiptId);
    }

    private String find(String path, String glob, JSONObject args) {
        findCalled = true;
        String prefix = optionalTargetPrefix(path);
        boolean global = !StringUtils.hasText(prefix) && !StringUtils.hasText(glob);
        List<String> files = new ArrayList<String>();
        try {
            walkArtifact(prefix, glob, false, new FileVisitor() {
                @Override
                public boolean visit(String relative, byte[] bytes) {
                    files.add("/target/" + relative);
                    return true;
                }
            });
        } catch (IOException e) {
            recordArtifactCoverageDebt("artifact-traversal-" + safeDebtToken(String.valueOf(artifactPath)),
                    "/target", "artifact inventory could not be enumerated: " + e.getMessage(),
                    "repair or extract the uploaded artifact and rerun the audit");
            return "error: " + e.getMessage();
        }
        Collections.sort(files);
        int offset = nonNegative(args, "offset", 0);
        int limit = bounded(args, "limit", MAX_FIND_PAGE, 1, MAX_FIND_PAGE);
        int start = Math.min(offset, files.size());
        int requestedEnd = Math.min(files.size(), start + limit);
        SearchPage page = renderSearchPage("find", files, start, requestedEnd);
        int end = page.end;
        if (page.rowTruncated) {
            coverageTruncated = true;
        }
        String cursorKey = searchKey("find", path, glob);
        SearchCursor cursor = findCursors.get(cursorKey);
        if (cursor == null) {
            cursor = new SearchCursor();
            findCursors.put(cursorKey, cursor);
        }
        if (offset == 0) {
            cursor.sequential = true;
            cursor.nextOffset = 0;
        } else if (offset != cursor.nextOffset) {
            cursor.sequential = false;
        }
        cursor.nextOffset = end;
        if (end >= files.size() && cursor.sequential) {
            cursor.complete = true;
            findCursors.remove(cursorKey);
        } else {
            cursor.complete = false;
        }
        if (global) {
            for (String file : files) {
                String relative = file.substring("/target/".length());
                discoveredFiles.add(relative);
                if (isReviewable(relative)) {
                    reviewableFiles.add(relative);
                } else {
                    excludedFiles.put(relative, exclusionReason(relative));
                }
                if (isArchiveName(relative)) {
                    discoveredArchives.add(relative);
                }
            }
            rootFindComplete = end >= files.size() && cursor.complete && !traversalTruncated;
        }
        if (files.isEmpty()) {
            if (global) {
                rootFindComplete = !traversalTruncated;
            }
            String receiptId = recordToolReceipt("find", defaultTargetPath(path),
                    Collections.<String>emptyList(),
                    cursor.complete && !traversalTruncated && artifactCoverageDebts.isEmpty(),
                    "global=" + global + ";total=0");
            return addReceiptMarker("(no files)", receiptId);
        }
        String output = page.output;
        // The generic renderer does not know find's global metadata.  Insert
        // it into the header without changing the bounded page body.
        int headerEnd = output.indexOf('\n');
        if (headerEnd >= 0) {
            String header = output.substring(0, headerEnd);
            StringBuilder enriched = new StringBuilder(header);
            enriched.append(" global=").append(global);
            if (global) {
                enriched.append(" reviewable=").append(reviewableFiles.size());
            }
            output = enriched.append(output.substring(headerEnd)).toString();
            // Header enrichment is small, but preserve the hard bound if an
            // unusually long archive path consumed the entire page budget.
            if (output.length() > MAX_SEARCH_OUTPUT_CHARS) {
                output = page.output;
            }
        }
        List<String> receiptPaths = new ArrayList<String>();
        for (String file : files.subList(start, end)) {
            if (file.startsWith("/target/")) {
                receiptPaths.add(file.substring("/target/".length()));
            }
        }
        String receiptId = recordToolReceipt("find", defaultTargetPath(path), receiptPaths,
                cursor.complete && !traversalTruncated && artifactCoverageDebts.isEmpty(),
                "global=" + global + ";total=" + files.size() + ";page=" + start + "-" + end);
        return addReceiptMarker(output, receiptId);
    }

    /**
     * Record one of the eight independent review passes.  A pass is only
     * considered complete when it references operation receipts emitted by
     * this tool instance; paths and operation ids supplied by the model are
     * never accepted on their own.
     */
    private String auditPass(JSONObject args) {
        if (args == null) {
            return "error: audit_pass arguments are required";
        }
        for (String key : args.keySet()) {
            if (!"passId".equals(key) && !"receiptIds".equals(key)
                    && !"note".equals(key) && !"counts".equals(key)
                    && !"scope".equals(key)) {
                return "error: audit_pass accepts passId, receiptIds, note, counts and scope";
            }
        }
        String passId = normalizePassId(args.getString("passId"));
        if (!isAuditPassId(passId)) {
            return "error: unknown audit pass id; use " + join(java.util.Arrays.asList(AUDIT_PASS_IDS), ", ");
        }
        JSONArray rawReceiptIds = args.getJSONArray("receiptIds");
        if (rawReceiptIds == null || rawReceiptIds.isEmpty()) {
            return "error: audit_pass.receiptIds must contain at least one observed receipt id";
        }
        String note = args.getString("note");
        if (!StringUtils.hasText(note)) {
            return "error: audit_pass.note is required";
        }
        List<String> receiptIds = new ArrayList<String>();
        Set<String> paths = new LinkedHashSet<String>();
        Set<String> kinds = new LinkedHashSet<String>();
        boolean allComplete = true;
        boolean hasTargetEvidence = false;
        for (Object raw : rawReceiptIds) {
            if (!(raw instanceof String) || !StringUtils.hasText((String) raw)) {
                return "error: audit_pass.receiptIds must contain non-empty strings";
            }
            String receiptId = ((String) raw).trim();
            ToolReceipt receipt = toolReceipts.get(receiptId);
            if (receipt == null) {
                return "error: audit_pass references unknown receipt " + receiptId;
            }
            if (!receiptIds.contains(receiptId)) {
                receiptIds.add(receiptId);
            }
            kinds.add(receipt.kind);
            allComplete = allComplete && receipt.complete && receipt.deliveryRetained;
            for (String path : receipt.paths) {
                if (!discoveredFiles.contains(path)) {
                    return "error: audit_pass receipt " + receiptId
                            + " contains path not present in the unfiltered find inventory: /target/" + path;
                }
                paths.add(path);
                hasTargetEvidence = true;
            }
            // A global find receipt is valid inventory evidence even though its
            // operation path is /target rather than a file.
            if (FIND.equals(receipt.kind) && receipt.global) {
                hasTargetEvidence = true;
            }
        }
        if (!hasTargetEvidence) {
            return "error: audit_pass requires receipt evidence tied to /target files";
        }
        if (!allComplete) {
            return "error: audit_pass receipts are still paginated or truncated; finish find/grep/read first";
        }
        if ("inventory".equals(passId)) {
            boolean completeInventory = false;
            for (String receiptId : receiptIds) {
                ToolReceipt receipt = toolReceipts.get(receiptId);
                if (receipt != null && FIND.equals(receipt.kind) && receipt.global
                        && receipt.complete && rootFindComplete) {
                    completeInventory = true;
                    break;
                }
            }
            if (!completeInventory) {
                return "error: inventory pass requires the final complete unfiltered find /target receipt";
            }
        } else if (FIND.equals(kinds.iterator().next()) && receiptIds.size() == 1) {
            return "error: non-inventory pass requires read or grep evidence, not find alone";
        }
        if ("independent-review".equals(passId)
                && (receiptIds.size() < 2 || !kinds.contains(READ) || !kinds.contains(GREP))) {
            return "error: independent-review requires at least one read and one grep receipt";
        }
        JSONObject counts = args.getJSONObject("counts");
        Map<String, Integer> validatedCounts = new LinkedHashMap<String, Integer>();
        if (counts != null) {
            for (String key : counts.keySet()) {
                Object rawValue = counts.get(key);
                if (!(rawValue instanceof Number)
                        || ((Number) rawValue).doubleValue() < 0
                        || ((Number) rawValue).doubleValue() != Math.rint(((Number) rawValue).doubleValue())
                        || Double.isInfinite(((Number) rawValue).doubleValue())
                        || Double.isNaN(((Number) rawValue).doubleValue())
                        || ((Number) rawValue).doubleValue() > Integer.MAX_VALUE) {
                    return "error: audit_pass.counts values must be non-negative integers";
                }
                validatedCounts.put(key, Integer.valueOf(((Number) rawValue).intValue()));
            }
        }
        ScopeData scope = parseScope(args.getJSONObject("scope"));
        if (scope.error != null) {
            return "error: " + scope.error;
        }
        PassReceipt pass = passReceipts.get(passId);
        if (pass == null) {
            pass = new PassReceipt(passId);
            passReceipts.put(passId, pass);
        }
        pass.receiptIds.addAll(receiptIds);
        pass.paths.addAll(paths);
        pass.note = note.trim();
        pass.complete = allComplete && semanticScopeSatisfied(passId, scope);
        pass.observedOperations = pass.receiptIds.size();
        pass.claimedCounts.putAll(validatedCounts);
        pass.mergeScope(scope);
        String scopeMessage = pass.complete ? "" : " semantic-scope=INCOMPLETE";
        return "accepted audit pass " + passId + " receipts=" + pass.receiptIds.size()
                + " paths=" + pass.paths.size() + " scope=" + scope.totalRows() + scopeMessage;
    }

    private static boolean semanticScopeSatisfied(String passId, ScopeData scope) {
        String[] required = REQUIRED_SCOPE_DIMENSIONS.get(passId);
        if (required == null || required.length == 0) {
            return true;
        }
        if (scope == null || !scope.provided) {
            return false;
        }
        for (String dimension : required) {
            if (!scope.declaredDimensions.contains(dimension)) {
                return false;
            }
        }
        return true;
    }

    private static String normalizePassId(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean isAuditPassId(String value) {
        if (value == null) {
            return false;
        }
        for (String item : AUDIT_PASS_IDS) {
            if (item.equals(value)) {
                return true;
            }
        }
        return false;
    }

    /** Validate the optional semantic scope attached to an audit pass. */
    private ScopeData parseScope(JSONObject scope) {
        ScopeData result = new ScopeData();
        pendingScopeError = null;
        if (scope == null) {
            return result;
        }
        result.provided = true;
        for (String key : scope.keySet()) {
            boolean known = "files".equals(key) || "locations".equals(key)
                    || "dimensions".equals(key);
            if (!known) {
                for (String dimension : SCOPE_DIMENSIONS) {
                    if (dimension.equals(key)) {
                        known = true;
                        break;
                    }
                }
            }
            if (!known) {
                result.error = "audit_pass.scope contains unknown field " + key;
                return result;
            }
        }
        JSONArray dimensions = scope.getJSONArray("dimensions");
        if (dimensions != null) {
            for (Object raw : dimensions) {
                if (!(raw instanceof String) || !StringUtils.hasText((String) raw)) {
                    result.error = "audit_pass.scope.dimensions must contain known non-empty strings";
                    return result;
                }
                String dimension = ((String) raw).trim().toLowerCase(Locale.ROOT);
                if (!contains(SCOPE_DIMENSIONS, dimension)) {
                    result.error = "audit_pass.scope.dimensions contains unknown dimension " + dimension;
                    return result;
                }
                if (!result.declaredDimensions.contains(dimension)) {
                    result.declaredDimensions.add(dimension);
                }
            }
        }
        JSONArray files = scope.getJSONArray("files");
        if (files != null) {
            for (Object raw : files) {
                if (!(raw instanceof String) || !StringUtils.hasText((String) raw)) {
                    result.error = "audit_pass.scope.files must contain non-empty paths";
                    return result;
                }
                String path = normalizeRelative((String) raw);
                if (!discoveredFiles.contains(path)) {
                    result.error = "audit_pass.scope.files path is absent from the unfiltered find inventory: /target/" + path;
                    return result;
                }
                result.files.add(path);
            }
        }
        JSONArray locations = scope.getJSONArray("locations");
        if (locations != null) {
            for (Object raw : locations) {
                Map<String, Object> row = normalizeScopeRow(raw, "locations", false);
                if (row == null) {
                    result.error = pendingScopeError;
                    return result;
                }
                result.locations.add(row);
            }
        }
        for (String dimension : SCOPE_DIMENSIONS) {
            JSONArray rows = scope.getJSONArray(dimension);
            if (rows == null) {
                continue;
            }
            List<Map<String, Object>> normalized = result.rows.get(dimension);
            for (Object raw : rows) {
                Map<String, Object> row = normalizeScopeRow(raw, dimension, true);
                if (row == null) {
                    result.error = pendingScopeError;
                    return result;
                }
                String id = String.valueOf(row.get("id"));
                boolean duplicate = false;
                for (Map<String, Object> existing : normalized) {
                    if (id.equals(String.valueOf(existing.get("id")))) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) {
                    normalized.add(row);
                }
            }
        }
        return result;
    }

    private static boolean contains(String[] values, String wanted) {
        if (wanted == null) {
            return false;
        }
        for (String value : values) {
            if (value.equals(wanted)) {
                return true;
            }
        }
        return false;
    }

    /** Normalize one scope row and require a read-backed target location. */
    private Map<String, Object> normalizeScopeRow(Object raw, String dimension, boolean requireId) {
        if (!(raw instanceof Map)) {
            setScopeError("audit_pass.scope." + dimension + " must contain objects");
            return null;
        }
        Map<?, ?> source = (Map<?, ?>) raw;
        String path = normalizeRelative(stringValue(source.get("path")));
        if (!StringUtils.hasText(path)) {
            path = normalizeRelative(stringValue(source.get("file")));
        }
        if (!StringUtils.hasText(path) || !discoveredFiles.contains(path)) {
            setScopeError("audit_pass.scope." + dimension
                    + " requires a path present in the unfiltered find inventory");
            return null;
        }
        int line = integerValue(source.get("line"), 0);
        int endLine = integerValue(source.get("endLine"), line);
        if (line < 0 || endLine < line) {
            setScopeError("audit_pass.scope." + dimension + " line/endLine must be non-negative and ordered");
            return null;
        }
        if (line == 0) {
            if (!fullyReadFiles.contains(path)) {
                setScopeError("audit_pass.scope." + dimension
                        + " with line=0 requires a complete read of " + path);
                return null;
            }
        } else {
            int span = endLine - line;
            if (span > 10000) {
                setScopeError("audit_pass.scope." + dimension + " range is too large");
                return null;
            }
            for (int current = line; current <= endLine; current++) {
                if (!isLineCovered(path, current)) {
                    setScopeError("audit_pass.scope." + dimension
                            + " location is outside a complete read range: " + path + ":" + current);
                    return null;
                }
            }
        }
        String id = stringValue(source.get("id"));
        if (!StringUtils.hasText(id)) {
            id = stringValue(source.get("logicalId"));
        }
        if (!StringUtils.hasText(id) && !requireId) {
            id = path + ":" + line;
        }
        if (requireId && !StringUtils.hasText(id)) {
            setScopeError("audit_pass.scope." + dimension + " requires a non-empty id/logicalId");
            return null;
        }
        Map<String, Object> normalized = new LinkedHashMap<String, Object>();
        normalized.put("id", id.trim());
        normalized.put("path", path);
        normalized.put("line", Integer.valueOf(line));
        normalized.put("endLine", Integer.valueOf(endLine));
        for (String key : new String[]{"state", "kind", "surface", "sinkFamily", "note"}) {
            String value = stringValue(source.get(key));
            if (StringUtils.hasText(value)) {
                normalized.put(key, value.trim());
            }
        }
        return normalized;
    }

    /* parseScope needs to return a useful error while keeping helpers small. */
    private String pendingScopeError;

    private void setScopeError(String error) {
        pendingScopeError = error;
    }

    private static String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
    }

    private static int integerValue(Object value, int fallback) {
        if (!(value instanceof Number)) {
            return fallback;
        }
        double number = ((Number) value).doubleValue();
        if (Double.isNaN(number) || Double.isInfinite(number)
                || number != Math.rint(number) || number < Integer.MIN_VALUE
                || number > Integer.MAX_VALUE) {
            return fallback;
        }
        return ((Number) value).intValue();
    }

    private String recordToolReceipt(String kind, String operationPath,
                                     List<String> paths, boolean complete, String detail) {
        String id = kind + "-" + (++nextReceiptId);
        ToolReceipt receipt = new ToolReceipt(id, kind, defaultTargetPath(operationPath),
                complete, detail);
        if (paths != null) {
            for (String path : paths) {
                String relative = normalizeRelative(path);
                if (StringUtils.hasText(relative) && !receipt.paths.contains(relative)) {
                    receipt.paths.add(relative);
                }
            }
        }
        receipt.global = FIND.equals(kind) && "/target".equals(receipt.operationPath);
        toolReceipts.put(id, receipt);
        return id;
    }

    /**
     * Keep archive failures actionable.  A single corrupt/deep/oversized nested
     * archive must not disappear into a generic "tool coverage" warning, because
     * the Web client and a resumed agent need to know which member was skipped.
     */
    private void recordArtifactCoverageDebt(String id, String path, String reason, String nextAction) {
        String key = StringUtils.hasText(id) ? id : "archive-coverage";
        if (!artifactCoverageDebts.containsKey(key)) {
            artifactCoverageDebts.put(key, new ArtifactCoverageDebt(key,
                    defaultText(path, "/target"), defaultText(reason, "archive coverage is incomplete"),
                    defaultText(nextAction, "inspect the archive member and rerun the audit")));
        }
        coverageTruncated = true;
    }

    private void appendArtifactCoverageDebts(JSONObject summary) {
        if (summary == null || artifactCoverageDebts.isEmpty()) {
            return;
        }
        JSONArray unresolved = summary.getJSONArray("unresolved");
        if (unresolved == null) {
            unresolved = new JSONArray();
            summary.put("unresolved", unresolved);
        }
        for (ArtifactCoverageDebt debt : artifactCoverageDebts.values()) {
            boolean present = false;
            for (Object item : unresolved) {
                if (item instanceof Map && debt.id.equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                    present = true;
                    break;
                }
            }
            if (present) {
                continue;
            }
            JSONObject row = new JSONObject();
            row.put("kind", "archive");
            row.put("id", debt.id);
            row.put("path", debt.path);
            row.put("reason", debt.reason);
            row.put("nextAction", debt.nextAction);
            unresolved.add(row);
        }
        JSONArray limitations = summary.getJSONArray("limitations");
        if (limitations == null) {
            limitations = new JSONArray();
            summary.put("limitations", limitations);
        }
        addUniqueString(limitations, "one or more archive members could not be fully enumerated or read");
    }

    private static String normalizeRelative(String path) {
        if (!StringUtils.hasText(path)) {
            return "";
        }
        String value = path.trim().replace('\\', '/');
        while (value.startsWith("/target/")) {
            value = value.substring("/target/".length());
        }
        return value.startsWith("/") ? value.substring(1) : value;
    }

    private static String safeDebtToken(String path) {
        String value = defaultText(path, "artifact").toLowerCase(Locale.ROOT)
                .replace('\\', '/').replaceAll("[^a-z0-9]+", "-");
        while (value.startsWith("-")) {
            value = value.substring(1);
        }
        while (value.endsWith("-")) {
            value = value.substring(0, value.length() - 1);
        }
        return value.length() > 96 ? value.substring(0, 96) : value;
    }

    private static String defaultTargetPath(String path) {
        return StringUtils.hasText(path) ? path : "/target";
    }

    private static String addReceiptMarker(String output, String receiptId) {
        String value = output == null ? "" : output;
        int newline = value.indexOf('\n');
        if (newline < 0) {
            return value + " [receiptId=" + receiptId + "]";
        }
        return value.substring(0, newline) + " receiptId=" + receiptId + value.substring(newline);
    }

    private String submit(JSONObject args) {
        for (String key : args.keySet()) {
            if (!"findings".equals(key) && !"auditSummary".equals(key)) {
                return "error: submit_findings accepts only findings and auditSummary";
            }
        }
        JSONArray array = args.getJSONArray("findings");
        if (array == null) {
            return "error: findings array is required";
        }
        JSONObject summary = args.getJSONObject("auditSummary");
        if (summary == null) {
            return "error: auditSummary is required";
        }
        boolean declaredComplete = "COMPLETE".equalsIgnoreCase(summary.getString("status"));
        String summaryError = AuditSummaryValidator.validate(summary);
        if (summaryError != null) {
            if (!declaredComplete) {
                return "error: " + summaryError;
            }
            // A COMPLETE claim with unfinished pass/debt metadata is a
            // recoverable early-stop signal. Preserve a valid PARTIAL envelope
            // for the final handoff, or ask the model to continue while budget
            // remains instead of treating the claim as a successful finish.
            summary = new JSONObject(AuditSummaryValidator.forcePartial(summary,
                    "model COMPLETE summary is not closed: " + summaryError));
        }
        List<UnifiedFinding> parsed;
        try {
            parsed = AiMemFindingParser.parseStrict(
                "{\"findings\":" + array.toJSONString() + "}", Math.max(1, array.size()));
        } catch (IllegalArgumentException invalid) {
            return "error: " + invalid.getMessage();
        }
        if (parsed.size() != array.size()) {
            return "error: findings contains invalid entries (valid " + parsed.size()
                    + "/" + array.size() + ")";
        }
        if (array.size() > Math.max(1, maxFindings)) {
            return "error: findings exceeds configured limit " + Math.max(1, maxFindings);
        }
        // Attach the runtime ledger before evaluating coverage.  This both
        // preserves the ledger in the Web result and prevents model-provided
        // reviewPasses from bypassing the receipt gate.
        attachPassLedger(summary);
        appendArtifactCoverageDebts(summary);
        enforceRuntimeCoverage(summary);
        if (declaredComplete && !isRuntimeCoverageComplete()) {
            submissionNeedsContinuation = true;
            if (!finalTurn) {
                rememberCheckpoint(parsed, summary);
                return "error: " + coverageContinuationMessage()
                        + "; the submission was saved as a PARTIAL checkpoint, keep auditing and retry";
            }
        }
        reconcileRuntimeCounts(summary);
        reconcileFindingEvidence(summary, parsed);
        reconcileSemanticScope(summary);
        // Evidence reconciliation runs after the first runtime gate because it
        // depends on the parsed finding rows.  A COMPLETE claim with a finding
        // outside the observed read ranges is just as unsafe as an unread file.
        if (declaredComplete && !isRuntimeCoverageComplete()) {
            submissionNeedsContinuation = true;
            if (!finalTurn) {
                rememberCheckpoint(parsed, summary);
                return "error: " + coverageContinuationMessage()
                        + "; finding evidence is not backed by a complete read, keep auditing and retry";
            }
        }
        ensurePartialDebt(summary);
        String reconciledError = AuditSummaryValidator.validate(summary);
        if (reconciledError != null) {
            return "error: " + reconciledError;
        }
        // A PARTIAL result is always a checkpoint before the final turn.  An
        // empty finding list is not evidence that the remaining source is
        // clean: models commonly submit an empty PARTIAL while they have only
        // inspected the first entry or sink.  Previously we treated a
        // PARTIAL with an arbitrary unresolved id as terminal, which dropped
        // the rest of the audit and caused real sibling vulnerabilities to be
        // missed.  Preserve every checkpoint and force the model to continue
        // until the explicit final-turn handoff (or a hard budget stop).
        if (!"COMPLETE".equalsIgnoreCase(summary.getString("status")) && !finalTurn) {
            rememberCheckpoint(parsed, summary);
            submissionNeedsContinuation = true;
            return "error: " + coverageContinuationMessage()
                    + "; PARTIAL is a checkpoint only before the final turn, continue with find/grep/read";
        }
        List<UnifiedFinding> finalFindings = mergeFindings(checkpointFindings, parsed);
        submitted = finalFindings;
        auditSummary = new LinkedHashMap<String, Object>();
        for (Map.Entry<String, Object> entry : summary.entrySet()) {
            auditSummary.put(entry.getKey(), entry.getValue());
        }
        return "accepted " + submitted.size() + " findings";
    }

    /** Preserve a non-terminal handoff and merge it with later submissions. */
    private void rememberCheckpoint(List<UnifiedFinding> findings, Map<String, Object> summary) {
        List<UnifiedFinding> merged = mergeFindings(checkpointFindings, findings);
        checkpointFindings.clear();
        checkpointFindings.addAll(merged);
        checkpointSummary = mergeSummaries(checkpointSummary, summary);
    }

    private static List<UnifiedFinding> mergeFindings(List<UnifiedFinding> previous,
                                                       List<UnifiedFinding> current) {
        Map<String, UnifiedFinding> merged = new LinkedHashMap<String, UnifiedFinding>();
        addFindings(merged, previous);
        addFindings(merged, current);
        return new ArrayList<UnifiedFinding>(merged.values());
    }

    private static void addFindings(Map<String, UnifiedFinding> target, List<UnifiedFinding> findings) {
        if (findings == null) {
            return;
        }
        for (UnifiedFinding finding : findings) {
            if (finding == null) {
                continue;
            }
            String key = checkpointFindingKey(finding, target.size());
            if (!target.containsKey(key)) {
                target.put(key, finding);
            }
        }
    }

    /**
     * Build a deduplication key that distinguishes independent findings which
     * happen to share a method.  UnifiedFindingFingerprint is still used at
     * persistence boundaries; using it here used to collapse (for example)
     * SQL injection and command injection findings reported for the same line,
     * or two parameters flowing to different sinks in one method.
     */
    private static String checkpointFindingKey(UnifiedFinding finding, int fallbackIndex) {
        if (finding == null) {
            return "null|" + fallbackIndex;
        }
        StringBuilder key = new StringBuilder("checkpoint/v2|");
        appendKey(key, finding.getFindingKey());
        appendKey(key, finding.getRuleCode());
        appendKey(key, finding.getType());
        appendKey(key, finding.getFile());
        appendKey(key, finding.getLine());
        appendKey(key, finding.getMethodName());
        if (finding.getEvidence() != null && !finding.getEvidence().isEmpty()) {
            for (com.codeaudit.code_audit_backend.analysis.EvidenceStep step : finding.getEvidence()) {
                if (step == null) {
                    continue;
                }
                appendKey(key, step.getRole());
                appendKey(key, step.getLogicalId());
                appendKey(key, step.getMethodSignature());
                appendKey(key, step.getMethodName());
                appendKey(key, step.getFile());
                appendKey(key, step.getLine());
                appendKey(key, step.getVariable());
                // A sink/effect can be represented only in the prose for some
                // languages; retain a bounded normalized description so those
                // rows do not disappear into one location-level duplicate.
                appendKey(key, boundedKeyText(step.getDescription()));
            }
        } else {
            appendKey(key, boundedKeyText(finding.getDescription()));
        }
        // If the model supplied no stable location/effect at all, retain the
        // row rather than silently dropping it as a duplicate.
        if (key.length() == "checkpoint/v2|".length()) {
            appendKey(key, "row-" + fallbackIndex);
        }
        return key.toString();
    }

    private static void appendKey(StringBuilder key, Object value) {
        String text = value == null ? "" : String.valueOf(value).trim()
                .replace('\\', '/').toLowerCase(Locale.ROOT);
        key.append(text.length()).append(':').append(text).append('|');
    }

    private static String boundedKeyText(String value) {
        if (value == null) {
            return "";
        }
        String normalized = value.trim().replaceAll("\\s+", " ");
        return normalized.length() > MAX_DEDUP_TEXT
                ? normalized.substring(0, MAX_DEDUP_TEXT) : normalized;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> mergeSummaries(Map<String, Object> previous,
                                                       Map<String, Object> current) {
        if (previous == null) {
            return AuditSummaryValidator.copy(current);
        }
        Map<String, Object> merged = AuditSummaryValidator.copy(current);
        if (merged == null) {
            return AuditSummaryValidator.copy(previous);
        }
        // Keep the most recent counters/status, but never discard debt or
        // limitations found by an earlier checkpoint.
        mergeObjectArray(merged, previous, "unresolved");
        mergeObjectArray(merged, previous, "exclusions");
        mergeStringArray(merged, previous, "limitations");
        mergeStringArray(merged, previous, "reviewPasses");
        return merged;
    }

    private static void mergeObjectArray(Map<String, Object> target, Map<String, Object> source, String key) {
        Object targetValue = target.get(key);
        Object sourceValue = source.get(key);
        if (!(targetValue instanceof List) || !(sourceValue instanceof Collection)) {
            return;
        }
        List<Object> values = (List<Object>) targetValue;
        for (Object item : (Collection<?>) sourceValue) {
            if (!values.contains(item)) {
                values.add(item);
            }
        }
    }

    private static void mergeStringArray(Map<String, Object> target, Map<String, Object> source, String key) {
        Object targetValue = target.get(key);
        Object sourceValue = source.get(key);
        if (!(targetValue instanceof List) || !(sourceValue instanceof Collection)) {
            return;
        }
        List<Object> values = (List<Object>) targetValue;
        for (Object item : (Collection<?>) sourceValue) {
            if (!values.contains(item)) {
                values.add(item);
            }
        }
    }

    /** PARTIAL without a debt marker is indistinguishable from a false clean handoff. */
    private static void ensurePartialDebt(JSONObject summary) {
        if (summary == null || "COMPLETE".equalsIgnoreCase(summary.getString("status"))) {
            return;
        }
        JSONArray unresolved = summary.getJSONArray("unresolved");
        JSONArray limitations = summary.getJSONArray("limitations");
        if (unresolved == null) {
            unresolved = new JSONArray();
            summary.put("unresolved", unresolved);
        }
        if (limitations == null) {
            limitations = new JSONArray();
            summary.put("limitations", limitations);
        }
        if (unresolved.isEmpty() && limitations.isEmpty()) {
            JSONObject debt = new JSONObject();
            debt.put("kind", "runtime");
            debt.put("id", "premature-handoff");
            debt.put("reason", "PARTIAL submission did not identify an unfinished pass or blocker");
            debt.put("nextAction", "continue inventory and entry/Sink/caller coverage before handoff");
            unresolved.add(debt);
            limitations.add("PARTIAL handoff requires a resumable coverage debt");
        }
    }

    /** Replace model-claimed pass names with receipts observed by this tool. */
    private void attachPassLedger(JSONObject summary) {
        if (summary == null) {
            return;
        }
        JSONArray ledger = new JSONArray();
        JSONArray completed = new JSONArray();
        for (String passId : AUDIT_PASS_IDS) {
            PassReceipt pass = passReceipts.get(passId);
            JSONObject row = new JSONObject();
            row.put("passId", passId);
            boolean complete = pass != null && pass.complete && passDeliveryRetained(pass);
            row.put("status", complete ? "COMPLETE" : "PARTIAL");
            JSONArray receiptIds = new JSONArray();
            JSONArray paths = new JSONArray();
            JSONArray receiptDetails = new JSONArray();
            int operations = 0;
            int readOperations = 0;
            int grepOperations = 0;
            int findOperations = 0;
            String note = "no accepted audit_pass receipt";
            JSONObject scope = new JSONObject();
            scope.put("provided", Boolean.FALSE);
            scope.put("dimensions", new JSONArray());
            if (pass != null) {
                for (String receiptId : pass.receiptIds) {
                    receiptIds.add(receiptId);
                    ToolReceipt receipt = toolReceipts.get(receiptId);
                    if (receipt == null) {
                        continue;
                    }
                    if (READ.equals(receipt.kind)) {
                        readOperations++;
                    } else if (GREP.equals(receipt.kind)) {
                        grepOperations++;
                    } else if (FIND.equals(receipt.kind)) {
                        findOperations++;
                    }
                    JSONObject detail = new JSONObject();
                    detail.put("receiptId", receipt.id);
                    detail.put("operation", receipt.kind);
                    detail.put("path", receipt.operationPath);
                    JSONArray detailPaths = new JSONArray();
                    detailPaths.addAll(receipt.paths);
                    detail.put("paths", detailPaths);
                    detail.put("complete", receipt.complete);
                    detail.put("deliveryRetained", receipt.deliveryRetained);
                    detail.put("sourceReceiptId", receipt.sourceReceiptId);
                    detail.put("detail", receipt.detail);
                    receiptDetails.add(detail);
                }
                paths.addAll(pass.paths);
                operations = pass.observedOperations;
                if (StringUtils.hasText(pass.note)) {
                    note = pass.note;
                }
                if (!pass.claimedCounts.isEmpty()) {
                    JSONObject counts = new JSONObject();
                    counts.putAll(pass.claimedCounts);
                    row.put("counts", counts);
                }
                scope.put("provided", Boolean.valueOf(pass.scopeProvided));
                JSONArray scopeDimensions = new JSONArray();
                scopeDimensions.addAll(pass.scopeDimensions);
                scope.put("dimensions", scopeDimensions);
                JSONArray scopeFiles = new JSONArray();
                scopeFiles.addAll(pass.scopeFiles);
                scope.put("files", scopeFiles);
                JSONArray scopeLocations = new JSONArray();
                scopeLocations.addAll(pass.scopeLocations);
                scope.put("locations", scopeLocations);
                for (String dimension : SCOPE_DIMENSIONS) {
                    JSONArray values = new JSONArray();
                    List<Map<String, Object>> rows = pass.scopeRows.get(dimension);
                    if (rows != null) {
                        values.addAll(rows);
                    }
                    scope.put(dimension, values);
                }
                row.put("scope", scope);
            }
            row.put("scopeStatus", pass == null || !pass.scopeProvided
                    ? "MISSING" : pass.complete ? "DECLARED" : "INCOMPLETE");
            if (pass == null) {
                for (String dimension : SCOPE_DIMENSIONS) {
                    scope.put(dimension, new JSONArray());
                }
            }
            row.put("scope", scope);
            row.put("receiptIds", receiptIds);
            row.put("paths", paths);
            row.put("operations", Integer.valueOf(operations));
            row.put("note", note);
            row.put("receipts", receiptDetails);
            JSONObject observed = new JSONObject();
            observed.put("receiptCount", Integer.valueOf(receiptDetails.size()));
            observed.put("pathCount", Integer.valueOf(paths.size()));
            observed.put("readOperations", Integer.valueOf(readOperations));
            observed.put("grepOperations", Integer.valueOf(grepOperations));
            observed.put("findOperations", Integer.valueOf(findOperations));
            if (pass != null) {
                observed.put("scopeFiles", Integer.valueOf(pass.scopeFiles.size()));
                observed.put("scopeLocations", Integer.valueOf(pass.scopeLocations.size()));
                observed.put("scopeDeclared", Boolean.valueOf(pass.scopeProvided));
                for (String dimension : SCOPE_DIMENSIONS) {
                    List<Map<String, Object>> rows = pass.scopeRows.get(dimension);
                    observed.put("scope" + capitalize(dimension),
                            Integer.valueOf(rows == null ? 0 : rows.size()));
                }
            }
            row.put("observed", observed);
            ledger.add(row);
            if (complete) {
                completed.add(passId);
            }
        }
        summary.put("passLedger", ledger);
        // Keep reviewPasses for Web compatibility, but derive it from actual
        // receipts rather than trusting model-supplied pass names.
        summary.put("reviewPasses", completed);
    }

    private boolean allPassesComplete() {
        for (String passId : AUDIT_PASS_IDS) {
            PassReceipt pass = passReceipts.get(passId);
            if (pass == null || !pass.complete || pass.receiptIds.isEmpty() || !passDeliveryRetained(pass)) {
                return false;
            }
        }
        return true;
    }

    private List<String> missingPassIds() {
        List<String> missing = new ArrayList<String>();
        for (String passId : AUDIT_PASS_IDS) {
            PassReceipt pass = passReceipts.get(passId);
            if (pass == null || !pass.complete || pass.receiptIds.isEmpty() || !passDeliveryRetained(pass)) {
                missing.add(passId);
            }
        }
        return missing;
    }

    private static void addUnresolvedDebt(JSONObject summary, String id, String reason, String nextAction) {
        JSONArray unresolved = summary.getJSONArray("unresolved");
        if (unresolved == null) {
            unresolved = new JSONArray();
            summary.put("unresolved", unresolved);
        }
        for (Object item : unresolved) {
            if (item instanceof Map && id.equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                return;
            }
        }
        JSONObject debt = new JSONObject();
        debt.put("kind", "runtime");
        debt.put("id", id);
        debt.put("reason", reason);
        debt.put("nextAction", nextAction);
        unresolved.add(debt);
    }

    private static boolean hasPrematureHandoff(JSONObject summary) {
        JSONArray unresolved = summary == null ? null : summary.getJSONArray("unresolved");
        if (unresolved == null) {
            return false;
        }
        for (Object item : unresolved) {
            if (item instanceof Map && "premature-handoff".equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                return true;
            }
        }
        return false;
    }

    /** Downgrade a model-declared COMPLETE result when the tool trace proves
     * that enumeration or a file body was still truncated/unread. */
    private void enforceRuntimeCoverage(JSONObject summary) {
        if (summary == null) {
            return;
        }
        appendArtifactCoverageDebts(summary);
        if (hasSourceDeliveryDebt()) {
            summary.put("status", "PARTIAL");
            addUnresolvedDebt(summary, "source-delivery", "source ranges were not retained in the final model input",
                    "read the required source ranges again and retain their output before adjudication");
        }
        if (!"COMPLETE".equalsIgnoreCase(summary.getString("status"))) {
            return;
        }
        boolean incomplete = !isRuntimeCoverageComplete();
        if (!reviewableFiles.isEmpty() && !fullyReadFiles.containsAll(reviewableFiles)) {
            incomplete = true;
        }
        if (!incomplete) {
            return;
        }
        summary.put("status", "PARTIAL");
        addUnresolvedDebt(summary, "tool-coverage", coverageContinuationMessage(),
                "page find/read and record all required audit_pass receipts");
        JSONArray limitations = summary.getJSONArray("limitations");
        if (limitations == null) {
            limitations = new JSONArray();
            summary.put("limitations", limitations);
        }
        limitations.add("runtime tool trace detected incomplete source coverage");
    }

    private boolean isRuntimeCoverageComplete() {
        return findCalled && rootFindComplete && findCursors.isEmpty() && grepCursors.isEmpty()
                && !traversalTruncated && !coverageTruncated
                && artifactCoverageDebts.isEmpty()
                && !hasSourceDeliveryDebt()
                && (reviewableFiles.isEmpty() || fullyReadFiles.containsAll(reviewableFiles))
                && allPassesComplete() && findingEvidenceComplete && semanticScopeComplete;
    }

    /**
     * Tie the locations shown in Web findings back to the actual read ledger.
     * A grep hit is a search hint, not source evidence: the corresponding file
     * and line must have been returned by read (or the whole file must have
     * been read when the line is unknown).  This closes a common false-
     * COMPLETE path where a model reports a sink from a truncated search page.
     */
    private void reconcileFindingEvidence(JSONObject summary, List<UnifiedFinding> findings) {
        JSONObject semantic = new JSONObject();
        JSONObject observed = new JSONObject();
        JSONArray debts = new JSONArray();
        Set<String> observedFiles = new LinkedHashSet<String>();
        Set<String> observedLocations = new LinkedHashSet<String>();
        int findingCount = findings == null ? 0 : findings.size();
        int locationCount = 0;
        int coveredLocationCount = 0;
        int evidenceStepCount = 0;
        int coveredEvidenceStepCount = 0;
        if (findings != null) {
            for (int findingIndex = 0; findingIndex < findings.size(); findingIndex++) {
                UnifiedFinding finding = findings.get(findingIndex);
                if (finding == null) {
                    continue;
                }
                String findingPath = normalizeRelative(finding.getFile());
                Integer findingLine = finding.getLine();
                locationCount++;
                if (checkEvidenceLocation(findingPath, findingLine, "finding-" + findingIndex,
                        observedFiles, observedLocations, debts)) {
                    coveredLocationCount++;
                }
                List<EvidenceStep> steps = finding.getEvidence();
                if (steps == null) {
                    continue;
                }
                for (int stepIndex = 0; stepIndex < steps.size(); stepIndex++) {
                    EvidenceStep step = steps.get(stepIndex);
                    if (step == null) {
                        continue;
                    }
                    evidenceStepCount++;
                    String stepPath = normalizeRelative(step.getFile());
                    Integer stepLine = step.getLine();
                    if (checkEvidenceLocation(stepPath, stepLine,
                            "finding-" + findingIndex + "-evidence-" + stepIndex,
                            observedFiles, observedLocations, debts)) {
                        coveredEvidenceStepCount++;
                    }
                }
            }
        }
        findingEvidenceComplete = debts.isEmpty();
        observed.put("findingCount", Integer.valueOf(findingCount));
        observed.put("locationCount", Integer.valueOf(locationCount));
        observed.put("coveredLocationCount", Integer.valueOf(coveredLocationCount));
        observed.put("evidenceStepCount", Integer.valueOf(evidenceStepCount));
        observed.put("coveredEvidenceStepCount", Integer.valueOf(coveredEvidenceStepCount));
        observed.put("filesRead", Integer.valueOf(observedFiles.size()));
        observed.put("locationsRead", Integer.valueOf(observedLocations.size()));
        JSONArray fileList = new JSONArray();
        fileList.addAll(observedFiles);
        semantic.put("status", findingEvidenceComplete ? "CLOSED" : "OPEN");
        semantic.put("observed", observed);
        semantic.put("files", fileList);
        semantic.put("unresolved", debts);
        summary.put("semanticCoverage", semantic);
        if (!findingEvidenceComplete
                && "COMPLETE".equalsIgnoreCase(summary.getString("status"))) {
            summary.put("status", "PARTIAL");
        }
        for (Object debt : debts) {
            if (debt instanceof Map) {
                Map<?, ?> row = (Map<?, ?>) debt;
                addUnresolvedDebt(summary, String.valueOf(row.get("id")),
                        String.valueOf(row.get("reason")), String.valueOf(row.get("nextAction")));
            }
        }
        if (!findingEvidenceComplete) {
            JSONArray limitations = summary.getJSONArray("limitations");
            if (limitations == null) {
                limitations = new JSONArray();
                summary.put("limitations", limitations);
            }
            addUniqueString(limitations,
                    "one or more finding locations are not backed by a complete read range");
        }
    }

    private boolean checkEvidenceLocation(String path, Integer line, String idSuffix,
                                          Set<String> observedFiles,
                                          Set<String> observedLocations,
                                          JSONArray debts) {
        if (!StringUtils.hasText(path)) {
            addEvidenceDebt(debts, "finding-evidence-missing-path-" + idSuffix,
                    "finding evidence did not provide a target-relative file path",
                    "report the real /target path and read it before submitting");
            return false;
        }
        if (!discoveredFiles.contains(path)) {
            addEvidenceDebt(debts, "finding-evidence-undiscovered-" + idSuffix,
                    "finding evidence path is absent from the unfiltered find inventory: " + path,
                    "run unfiltered find /target and inspect the referenced file");
            return false;
        }
        observedFiles.add(path);
        int lineNumber = line == null ? 0 : Math.max(0, line.intValue());
        boolean covered = lineNumber > 0
                ? isLineCovered(path, lineNumber)
                : fullyReadFiles.contains(path);
        String location = path + ":" + lineNumber;
        if (covered) {
            observedLocations.add(location);
            return true;
        }
        addEvidenceDebt(debts, "finding-evidence-unread-" + idSuffix,
                "finding evidence is not covered by a complete read range: " + location,
                "read the referenced file range to the end and resubmit the finding");
        return false;
    }

    /**
     * Reconcile non-zero model coverage counters with explicit read-backed
     * scope rows supplied to audit_pass.  Counts without a stable scope id are
     * useful as a partial hint, but cannot close a COMPLETE handoff.
     */
    private void reconcileSemanticScope(JSONObject summary) {
        JSONObject semantic = summary.getJSONObject("semanticCoverage");
        if (semantic == null) {
            semantic = new JSONObject();
            semantic.put("status", "CLOSED");
            semantic.put("files", new JSONArray());
            semantic.put("observed", new JSONObject());
            semantic.put("unresolved", new JSONArray());
            summary.put("semanticCoverage", semantic);
        }
        JSONObject scopeSummary = new JSONObject();
        JSONArray semanticDebt = semantic.getJSONArray("unresolved");
        if (semanticDebt == null) {
            semanticDebt = new JSONArray();
            semantic.put("unresolved", semanticDebt);
        }
        JSONObject coverage = summary.getJSONObject("coverage");
        semanticScopeComplete = true;
        // A receipt proves that a pass looked at bytes; it does not prove that
        // the pass enumerated the semantic units it was responsible for.  The
        // required-dimension declarations make an explicit empty ledger
        // distinguishable from an omitted ledger.
        for (Map.Entry<String, String[]> required : REQUIRED_SCOPE_DIMENSIONS.entrySet()) {
            PassReceipt pass = passReceipts.get(required.getKey());
            for (String dimension : required.getValue()) {
                if (pass == null || !pass.scopeProvided
                        || !pass.scopeDimensions.contains(dimension)) {
                    semanticScopeComplete = false;
                    addScopeDebt(semanticDebt, required.getKey() + "-" + dimension + "-scope-missing",
                            required.getKey() + " did not declare a read-backed " + dimension + " ledger",
                            "call audit_pass " + required.getKey()
                                    + " with scope.dimensions including " + dimension);
                }
            }
        }
        for (String dimension : SCOPE_DIMENSIONS) {
            int claimed = claimedScopeCount(coverage, dimension);
            int reviewed = claimedReviewedCount(coverage, dimension);
            Set<String> ids = new LinkedHashSet<String>();
            Set<String> passIds = new LinkedHashSet<String>();
            for (Map.Entry<String, PassReceipt> entry : passReceipts.entrySet()) {
                PassReceipt pass = entry.getValue();
                List<Map<String, Object>> rows = pass.scopeRows.get(dimension);
                if (rows == null || rows.isEmpty()) {
                    continue;
                }
                passIds.add(entry.getKey());
                for (Map<String, Object> row : rows) {
                    if (row.get("id") != null) {
                        ids.add(String.valueOf(row.get("id")));
                    }
                }
            }
            JSONObject observed = new JSONObject();
            observed.put("claimed", Integer.valueOf(claimed));
            observed.put("claimedReviewed", Integer.valueOf(reviewed));
            observed.put("scoped", Integer.valueOf(ids.size()));
            JSONArray observedPasses = new JSONArray();
            observedPasses.addAll(passIds);
            observed.put("passes", observedPasses);
            scopeSummary.put(dimension, observed);
            int requiredRows = Math.max(claimed, reviewed);
            if (ids.size() < requiredRows) {
                semanticScopeComplete = false;
                addScopeDebt(semanticDebt, dimension + "-scope-count",
                        "coverage reports " + requiredRows + " " + dimension
                                + " but only " + ids.size() + " read-backed scope ids were observed",
                        "add one read-backed scope row per " + dimension + " in audit_pass");
            }
            String[] requiredPasses = requiredScopePasses(dimension);
            for (String requiredPass : requiredPasses) {
                PassReceipt pass = passReceipts.get(requiredPass);
                if (pass == null || !pass.scopeProvided
                        || !pass.scopeDimensions.contains(dimension)) {
                    semanticScopeComplete = false;
                    addScopeDebt(semanticDebt, dimension + "-scope-pass-" + requiredPass,
                            dimension + " scope is not explicitly attached to the " + requiredPass + " pass",
                            "attach scope dimension " + dimension + " to audit_pass " + requiredPass);
                }
            }
        }
        JSONObject observedRoot = semantic.getJSONObject("observed");
        if (observedRoot == null) {
            observedRoot = new JSONObject();
            semantic.put("observed", observedRoot);
        }
        observedRoot.put("scope", scopeSummary);
        if (!semanticScopeComplete) {
            semantic.put("status", "OPEN");
            if ("COMPLETE".equalsIgnoreCase(summary.getString("status"))) {
                summary.put("status", "PARTIAL");
            }
            addUniqueString(summary.getJSONArray("limitations"),
                    "non-zero coverage counters are missing read-backed semantic scope");
            for (Object debt : semanticDebt) {
                if (debt instanceof Map) {
                    Map<?, ?> row = (Map<?, ?>) debt;
                    addUnresolvedDebt(summary, String.valueOf(row.get("id")),
                            String.valueOf(row.get("reason")), String.valueOf(row.get("nextAction")));
                }
            }
        }
    }

    private static int claimedScopeCount(JSONObject coverage, String dimension) {
        if (coverage == null) {
            return 0;
        }
        String field;
        if ("entries".equals(dimension)) {
            field = "entriesDiscovered";
        } else if ("branches".equals(dimension)) {
            field = "branchesDiscovered";
        } else if ("sinks".equals(dimension)) {
            field = "sinksDiscovered";
        } else {
            field = "callersReconciled";
        }
        return Math.max(0, coverage.getIntValue(field));
    }

    private static int claimedReviewedCount(JSONObject coverage, String dimension) {
        if (coverage == null) {
            return 0;
        }
        String field;
        if ("entries".equals(dimension)) {
            field = "entriesReviewed";
        } else if ("branches".equals(dimension)) {
            field = "branchesReviewed";
        } else if ("sinks".equals(dimension)) {
            field = "sinksReviewed";
        } else {
            field = "callersReconciled";
        }
        return Math.max(0, coverage.getIntValue(field));
    }

    private static String[] requiredScopePasses(String dimension) {
        if ("entries".equals(dimension)) {
            return new String[]{"entrypoints-authz", "independent-review"};
        }
        if ("branches".equals(dimension)) {
            return new String[]{"business-state", "independent-review"};
        }
        if ("sinks".equals(dimension)) {
            return new String[]{"injections-dataflow", "sinks-callers", "independent-review"};
        }
        if ("callers".equals(dimension)) {
            return new String[]{"sinks-callers", "independent-review"};
        }
        return new String[0];
    }

    private static void addScopeDebt(JSONArray debts, String id, String reason, String nextAction) {
        for (Object item : debts) {
            if (item instanceof Map && id.equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                return;
            }
        }
        JSONObject debt = new JSONObject();
        debt.put("kind", id.contains("sink") ? "sink" : id.contains("branch") ? "branch" : id.contains("caller") ? "runtime" : "entry");
        debt.put("id", id);
        debt.put("reason", reason);
        debt.put("nextAction", nextAction);
        debts.add(debt);
    }

    private static void addEvidenceDebt(JSONArray debts, String id, String reason, String nextAction) {
        for (Object item : debts) {
            if (item instanceof Map && id.equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                return;
            }
        }
        JSONObject debt = new JSONObject();
        debt.put("kind", "entry");
        debt.put("id", id);
        debt.put("reason", reason);
        debt.put("nextAction", nextAction);
        debts.add(debt);
    }

    private static void addUniqueString(JSONArray values, String value) {
        if (!StringUtils.hasText(value) || values.contains(value)) {
            return;
        }
        values.add(value);
    }

    private boolean isLineCovered(String path, int line) {
        if (line <= 0) {
            return fullyReadFiles.contains(path);
        }
        ReadCoverage coverage = readCoverage.get(path);
        return coverage != null && coverage.coversLine(line);
    }

    /** Merge observable tool facts into the model summary so the Web UI cannot
     * display a smaller/cleaner inventory than the tool actually saw. */
    private void reconcileRuntimeCounts(JSONObject summary) {
        JSONObject inventory = summary.getJSONObject("inventory");
        if (inventory == null || !findCalled) {
            return;
        }
        int reviewed = intersectionSize(fullyReadFiles, reviewableFiles);
        int partial = intersectionSize(partialFiles, reviewableFiles);
        int unread = Math.max(0, reviewableFiles.size() - reviewed - partial);
        int skipped = Math.max(0, discoveredFiles.size() - reviewableFiles.size());
        if (rootFindComplete) {
            inventory.put("filesDiscovered", discoveredFiles.size());
            inventory.put("filesReviewed", reviewed);
            inventory.put("filesPartial", partial);
            inventory.put("filesUnread", unread);
            inventory.put("filesSkipped", skipped);
            inventory.put("artifactsDiscovered", Math.max(inventory.getIntValue("artifactsDiscovered"),
                    discoveredArchives.size() + (Files.isDirectory(artifactPath) ? 0 : 1)));
            appendRuntimeExclusions(summary);
        } else {
            inventory.put("filesDiscovered",
                    Math.max(inventory.getIntValue("filesDiscovered"), discoveredFiles.size()));
            inventory.put("filesReviewed", Math.max(inventory.getIntValue("filesReviewed"), reviewed));
            inventory.put("filesPartial", Math.max(inventory.getIntValue("filesPartial"), partial));
            inventory.put("filesUnread", Math.max(inventory.getIntValue("filesUnread"), unread));
            inventory.put("filesSkipped", Math.max(inventory.getIntValue("filesSkipped"), skipped));
            inventory.put("artifactsDiscovered", Math.max(inventory.getIntValue("artifactsDiscovered"),
                    discoveredArchives.size() + (Files.isDirectory(artifactPath) ? 0 : 1)));
            appendRuntimeExclusions(summary);
        }
        if (!isRuntimeCoverageComplete()
                && "COMPLETE".equalsIgnoreCase(summary.getString("status"))) {
            summary.put("status", "PARTIAL");
        }
    }

    private int intersectionSize(Set<String> left, Set<String> right) {
        int count = 0;
        for (String value : left) {
            if (right.contains(value)) {
                count++;
            }
        }
        return count;
    }

    private void appendRuntimeExclusions(JSONObject summary) {
        if (summary == null || excludedFiles.isEmpty()) {
            return;
        }
        JSONArray exclusions = summary.getJSONArray("exclusions");
        if (exclusions == null) {
            exclusions = new JSONArray();
            summary.put("exclusions", exclusions);
        }
        Set<String> existing = new LinkedHashSet<String>();
        for (Object item : exclusions) {
            if (item instanceof Map && ((Map<?, ?>) item).get("path") != null) {
                existing.add(String.valueOf(((Map<?, ?>) item).get("path")));
            }
        }
        for (Map.Entry<String, String> entry : excludedFiles.entrySet()) {
            if (existing.contains(entry.getKey())) {
                continue;
            }
            JSONObject row = new JSONObject();
            row.put("path", entry.getKey());
            row.put("reason", entry.getValue());
            exclusions.add(row);
        }
    }

    private static String exclusionReason(String relative) {
        String lower = relative == null ? "" : relative.toLowerCase(Locale.ROOT).replace('\\', '/');
        String name = lower.substring(lower.lastIndexOf('/') + 1);
        if (name.endsWith(".jar") || name.endsWith(".war") || name.endsWith(".ear")
                || name.endsWith(".zip") || name.endsWith(".gz")) {
            return "archive container is inventoried separately; nested members are reviewed when addressable";
        }
        if (name.endsWith(".png") || name.endsWith(".jpg") || name.endsWith(".jpeg")
                || name.endsWith(".gif") || name.endsWith(".ico") || name.endsWith(".webp")
                || name.endsWith(".svg") || name.endsWith(".woff") || name.endsWith(".woff2")
                || name.endsWith(".ttf") || name.endsWith(".eot") || name.endsWith(".mp3")
                || name.endsWith(".mp4") || name.endsWith(".avi") || name.endsWith(".mov")
                || name.endsWith(".pdf")) {
            return "non-executable binary/static asset";
        }
        return "classified as non-reviewable inventory member";
    }

    private ArtifactBytes readArtifactBytes(String relative) throws IOException {
        if (Files.isDirectory(artifactPath)) {
            int nestedMarker = relative.indexOf("!/");
            String outerRelative = nestedMarker < 0 ? relative : relative.substring(0, nestedMarker);
            Path file = artifactPath.resolve(outerRelative).normalize();
            if (!file.startsWith(artifactPath.toAbsolutePath().normalize()) && !file.startsWith(artifactPath.normalize())) {
                return null;
            }
            if (!Files.isRegularFile(file)) {
                return null;
            }
            long size = Files.size(file);
            ArtifactBytes outer = new ArtifactBytes(readFileLimited(file), size > MAX_ARTIFACT_BYTES);
            if (nestedMarker < 0) {
                return outer;
            }
            ArtifactBytes nested = readNestedZipEntry(outer.bytes,
                    relative.substring(nestedMarker + 2), 1);
            if (nested == null) {
                return null;
            }
            return new ArtifactBytes(nested.bytes, outer.truncated || nested.truncated);
        }
        try (ZipFile zip = ArchiveZips.open(artifactPath.toFile())) {
            int nestedMarker = relative.indexOf("!/");
            if (nestedMarker < 0) {
                return readZipEntry(zip, relative);
            }
            String outer = relative.substring(0, nestedMarker);
            String inner = relative.substring(nestedMarker + 2);
            ArtifactBytes outerBytes = readZipEntry(zip, outer);
            return outerBytes == null ? null : readNestedZipEntry(outerBytes.bytes, inner, 1);
        }
    }

    private static ArtifactBytes readZipEntry(ZipFile zip, String name) throws IOException {
        ZipEntry entry = zip.getEntry(name);
        if (entry == null || entry.isDirectory()) {
            return null;
        }
        try (InputStream in = zip.getInputStream(entry)) {
            long size = entry.getSize();
            LimitedBytes limited = readLimitedWithFlag(in, MAX_ARTIFACT_BYTES);
            return new ArtifactBytes(limited.bytes,
                    limited.truncated || (size >= 0 && size > MAX_ARTIFACT_BYTES));
        }
    }

    /** Resolve a virtual nested-archive path such as lib/app.jar!/com/acme/X.class. */
    private static ArtifactBytes readNestedZipEntry(byte[] archive, String path, int depth) throws IOException {
        if (archive == null || !StringUtils.hasText(path) || depth > MAX_ARCHIVE_DEPTH) {
            return null;
        }
        int nestedMarker = path.indexOf("!/");
        String wanted = nestedMarker < 0 ? path : path.substring(0, nestedMarker);
        String remainder = nestedMarker < 0 ? null : path.substring(nestedMarker + 2);
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(archive), ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                if (entry.isDirectory() || !wanted.equals(entry.getName().replace('\\', '/'))) {
                    continue;
                }
                LimitedBytes limited = readLimitedWithFlag(in, MAX_ARTIFACT_BYTES);
                byte[] bytes = limited.bytes;
                boolean truncated = limited.truncated
                        || (entry.getSize() >= 0 && entry.getSize() > MAX_ARTIFACT_BYTES);
                if (remainder == null || remainder.length() == 0) {
                    return new ArtifactBytes(bytes, truncated);
                }
                ArtifactBytes nested = readNestedZipEntry(bytes, remainder, depth + 1);
                if (nested == null) {
                    return null;
                }
                return new ArtifactBytes(nested.bytes, truncated || nested.truncated);
            }
        }
        return null;
    }

    /** Read at most maxBytes while retaining whether an unknown-size stream crossed the limit. */
    private static LimitedBytes readLimitedWithFlag(InputStream input, long maxBytes) throws IOException {
        if (input == null) {
            return new LimitedBytes(new byte[0], false);
        }
        long limit = Math.max(0L, maxBytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(limit, 8192L));
        byte[] buffer = new byte[8192];
        long total = 0L;
        boolean truncated = false;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            if (read == 0) {
                continue;
            }
            long remaining = limit - total;
            if (remaining > 0) {
                int keep = (int) Math.min((long) read, remaining);
                out.write(buffer, 0, keep);
            }
            total += read;
            if (total > limit) {
                truncated = true;
                break;
            }
        }
        return new LimitedBytes(out.toByteArray(), truncated);
    }

    private void walkArtifact(String prefix, String glob, boolean contentRequired, FileVisitor visitor)
            throws IOException {
        String globLower = glob == null ? null : glob.toLowerCase(Locale.ROOT);
        if (walkCache.replayable(contentRequired)) {
            if (replayWalk(prefix, globLower, contentRequired, visitor)) {
                return;
            }
            // Too many uncached members: a sequential sweep (which re-records
            // the cache) beats resolving them one archive-open at a time.
        }
        walkCache.beginFill();
        FileVisitor recording = new FileVisitor() {
            @Override
            public boolean visit(String relative, byte[] bytes) throws IOException {
                walkCache.record(relative, bytes, contentRequired);
                return visitor.visit(relative, bytes);
            }
        };
        try {
            if (Files.isDirectory(artifactPath)) {
                walkDir(artifactPath, artifactPath, prefix, globLower, contentRequired,
                        recording, new int[]{0});
                return;
            }
            try (ZipFile zip = ArchiveZips.open(artifactPath.toFile())) {
                java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
                int[] visited = new int[]{0};
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory()) {
                        continue;
                    }
                    String name = entry.getName().replace('\\', '/');
                    visited[0]++;
                    if (visited[0] > MAX_ARCHIVE_ENTRIES) {
                        traversalTruncated = true;
                        return;
                    }
                    byte[] bytes = null;
                    if (contentRequired || isArchiveName(name)) {
                        try (InputStream in = zip.getInputStream(entry)) {
                            LimitedBytes limited = readLimitedWithFlag(in, MAX_ARTIFACT_BYTES);
                            bytes = limited.bytes;
                            if (limited.truncated) {
                                recordArtifactCoverageDebt("archive-size-" + safeDebtToken(name),
                                        "/target/" + name,
                                        "archive member exceeds the maximum readable size",
                                        "split the archive or inspect it with a larger bounded reader");
                            }
                        } catch (IOException archiveReadError) {
                            if (isArchiveName(name)) {
                                recordArtifactCoverageDebt("archive-read-" + safeDebtToken(name),
                                        "/target/" + name,
                                        "archive member could not be read: " + archiveReadError.getMessage(),
                                        "repair or extract this archive member before claiming complete coverage");
                            }
                            continue;
                        }
                        if (entry.getSize() >= 0 && entry.getSize() > MAX_ARTIFACT_BYTES) {
                            coverageTruncated = true;
                            if (isArchiveName(name)) {
                                recordArtifactCoverageDebt("archive-size-" + safeDebtToken(name),
                                        "/target/" + name,
                                        "archive member exceeds the maximum readable size",
                                        "split the archive or inspect it with a larger bounded reader");
                            }
                        }
                    }
                    if (matchPrefixGlob(name, prefix, globLower)
                            && !recording.visit(name, contentRequired ? (bytes == null ? new byte[0] : bytes) : new byte[0])) {
                        return;
                    }
                    if (isArchiveName(name) && bytes != null) {
                        try {
                            walkNestedArchive(bytes, name, prefix, globLower, contentRequired, recording,
                                    1, visited);
                        } catch (IOException nestedError) {
                            recordArtifactCoverageDebt("archive-corrupt-" + safeDebtToken(name),
                                    "/target/" + name,
                                    "nested archive could not be enumerated: " + nestedError.getMessage(),
                                    "repair or extract this archive member and rerun the audit");
                        }
                    }
                }
            }
        } finally {
            walkCache.endFill(contentRequired, !traversalTruncated);
        }
    }

    /**
     * Serve a walk from the recorded inventory.  Returns false when too many
     * members need an individual re-read, asking the caller for a full walk.
     */
    private boolean replayWalk(String prefix, String globLower, boolean contentRequired,
                               FileVisitor visitor) throws IOException {
        int misses = 0;
        for (String relative : walkCache.paths()) {
            if (!matchPrefixGlob(relative, prefix, globLower)) {
                continue;
            }
            byte[] bytes = new byte[0];
            if (contentRequired) {
                bytes = walkCache.cachedBytes(relative);
                if (bytes == null) {
                    misses++;
                    if (walkCache.missBudgetExceeded(misses)) {
                        return false;
                    }
                    try {
                        ArtifactBytes resolved = readArtifactBytes(relative);
                        if (resolved == null) {
                            // The member was visited at fill time with empty
                            // bytes (empty file) or skipped; mirror the fill.
                            bytes = new byte[0];
                        } else {
                            bytes = resolved.bytes;
                        }
                    } catch (IOException unresolved) {
                        // Fill-time debt for unreadable members still gates
                        // coverage; replay just mirrors the skipped visit.
                        continue;
                    }
                }
            }
            if (!visitor.visit(relative, bytes)) {
                return true;
            }
        }
        return true;
    }

    private void walkNestedArchive(byte[] archive, String archivePath, String prefix, String glob,
                                   boolean contentRequired, FileVisitor visitor, int depth, int[] visited)
            throws IOException {
        if (archive == null || depth > MAX_ARCHIVE_DEPTH) {
            if (archive != null && depth > MAX_ARCHIVE_DEPTH) {
                traversalTruncated = true;
                recordArtifactCoverageDebt("archive-depth-" + safeDebtToken(archivePath),
                        "/target/" + archivePath,
                        "nested archive depth exceeds the configured limit " + MAX_ARCHIVE_DEPTH,
                        "split the artifact or review the deeper archive as a separate target");
            }
            return;
        }
        boolean sawEntry = false;
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(archive), ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                sawEntry = true;
                visited[0]++;
                if (visited[0] > MAX_ARCHIVE_ENTRIES) {
                    traversalTruncated = true;
                    recordArtifactCoverageDebt("archive-entry-limit-" + safeDebtToken(archivePath),
                            "/target/" + archivePath,
                            "nested archive entry count exceeds " + MAX_ARCHIVE_ENTRIES,
                            "split the archive or review the remaining entries separately");
                    return;
                }
                String name = archivePath + "!/" + entry.getName().replace('\\', '/');
                byte[] bytes = null;
                if (contentRequired || isArchiveName(name)) {
                    try {
                        LimitedBytes limited = readLimitedWithFlag(in, MAX_ARTIFACT_BYTES);
                        bytes = limited.bytes;
                        if (limited.truncated) {
                            recordArtifactCoverageDebt("archive-size-" + safeDebtToken(name),
                                    "/target/" + name,
                                    "nested archive member exceeds the maximum readable size",
                                    "split the archive or inspect it with a larger bounded reader");
                        }
                    } catch (IOException memberError) {
                        if (isArchiveName(name)) {
                            recordArtifactCoverageDebt("archive-read-" + safeDebtToken(name),
                                    "/target/" + name,
                                    "nested archive member could not be read: " + memberError.getMessage(),
                                    "repair or extract this archive member before claiming complete coverage");
                        }
                        continue;
                    }
                    if (entry.getSize() >= 0 && entry.getSize() > MAX_ARTIFACT_BYTES) {
                        coverageTruncated = true;
                        if (isArchiveName(name)) {
                            recordArtifactCoverageDebt("archive-size-" + safeDebtToken(name),
                                    "/target/" + name,
                                    "nested archive member exceeds the maximum readable size",
                                    "split the archive or inspect it with a larger bounded reader");
                        }
                    }
                }
                if (matchPrefixGlob(name, prefix, glob)
                        && !visitor.visit(name, contentRequired ? (bytes == null ? new byte[0] : bytes) : new byte[0])) {
                    return;
                }
                if (isArchiveName(name) && bytes != null) {
                    walkNestedArchive(bytes, name, prefix, glob, contentRequired, visitor,
                            depth + 1, visited);
                }
            }
        } catch (IOException nestedError) {
            recordArtifactCoverageDebt("archive-corrupt-" + safeDebtToken(archivePath),
                    "/target/" + archivePath,
                    "nested archive could not be enumerated: " + nestedError.getMessage(),
                    "repair or extract this archive member and rerun the audit");
            // Keep the inventory already collected from sibling entries.  The
            // caller can still submit a PARTIAL result with this precise debt.
            return;
        }
        if (!sawEntry && !looksLikeZip(archive)) {
            recordArtifactCoverageDebt("archive-invalid-" + safeDebtToken(archivePath),
                    "/target/" + archivePath,
                    "archive member is not a readable ZIP/JAR/WAR stream",
                    "repair or extract this archive member and rerun the audit");
        }
    }

    private static boolean looksLikeZip(byte[] bytes) {
        if (bytes == null || bytes.length < 4) {
            return false;
        }
        int scan = Math.min(bytes.length, 64 * 1024);
        for (int i = 0; i <= scan - 4; i++) {
            if (bytes[i] == 'P' && bytes[i + 1] == 'K'
                    && ((bytes[i + 2] == 3 && bytes[i + 3] == 4)
                    || (bytes[i + 2] == 5 && bytes[i + 3] == 6)
                    || (bytes[i + 2] == 7 && bytes[i + 3] == 8))) {
                return true;
            }
        }
        int tailStart = Math.max(0, bytes.length - 64 * 1024);
        for (int i = tailStart; i <= bytes.length - 4; i++) {
            if (bytes[i] == 'P' && bytes[i + 1] == 'K'
                    && (bytes[i + 2] == 5 || bytes[i + 2] == 6)) {
                return true;
            }
        }
        return false;
    }

    private void walkDir(Path root, Path directory, String prefix, String glob, boolean contentRequired,
                         FileVisitor visitor, int[] visited)
            throws IOException {
        if (visited[0] > 20000) {
            traversalTruncated = true;
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path child : stream) {
                visited[0]++;
                String name = child.getFileName().toString();
                // Keep security-relevant dotfiles (.env, .htaccess, CI and
                // deployment manifests), but do not descend into VCS control
                // directories that cannot be part of the deployed artifact.
                if (".git".equals(name) || ".svn".equals(name) || ".hg".equals(name)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    walkDir(root, child, prefix, glob, contentRequired, visitor, visited);
                    continue;
                }
                String relative = root.relativize(child).toString().replace('\\', '/');
                long size = Files.size(child);
                boolean matches = matchPrefixGlob(relative, prefix, glob);
                if (contentRequired && size > MAX_ARTIFACT_BYTES) {
                    coverageTruncated = true;
                }
                if (matches && !visitor.visit(relative, contentRequired ? readFileLimited(child) : new byte[0])) {
                    return;
                }
                if (isArchiveName(relative)) {
                    // readFileLimited() can return a prefix for a large
                    // archive.  Mark that loss explicitly; otherwise the
                    // nested walk may look complete and a model can claim
                    // COMPLETE while hidden members were never enumerated.
                    if (size > MAX_ARTIFACT_BYTES) {
                        recordArtifactCoverageDebt("archive-size-" + safeDebtToken(relative),
                                "/target/" + relative,
                                "archive member exceeds the maximum readable size",
                                "split the archive or inspect it with a larger bounded reader");
                    }
                    byte[] archive = readFileLimited(child);
                    walkNestedArchive(archive, relative, prefix, glob, contentRequired, visitor,
                            1, visited);
                }
            }
        }
    }

    private static boolean isArchiveName(String path) {
        String lower = path == null ? "" : path.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".zip");
    }

    /** Content classes grep distinguishes when matching archive members. */
    private enum MemberKind {
        CLASS, TEXT, BINARY
    }

    /**
     * The class magic wins over the NUL heuristic (bytecode is full of NULs);
     * the NUL heuristic mirrors GNU grep so binary assets never produce
     * mojibake "hits" under a forced UTF-8 decode.
     */
    private static MemberKind classifyMember(byte[] bytes) {
        if (bytes == null || bytes.length < 4) {
            return MemberKind.TEXT;
        }
        if ((bytes[0] & 0xFF) == 0xCA && (bytes[1] & 0xFF) == 0xFE
                && (bytes[2] & 0xFF) == 0xBA && (bytes[3] & 0xFF) == 0xBE) {
            return MemberKind.CLASS;
        }
        int sniff = Math.min(bytes.length, 8192);
        for (int i = 0; i < sniff; i++) {
            if (bytes[i] == 0) {
                return MemberKind.BINARY;
            }
        }
        return MemberKind.TEXT;
    }

    private static String clipGrepLine(String line) {
        return line.length() > MAX_GREP_LINE
                ? line.substring(0, MAX_GREP_LINE) + "..."
                : line;
    }

    private static boolean matchPrefixGlob(String relative, String prefix, String glob) {
        if (StringUtils.hasText(prefix) && !relative.equals(prefix) && !relative.startsWith(prefix.endsWith("/") ? prefix : prefix + "/")) {
            return false;
        }
        if (!StringUtils.hasText(glob)) {
            return true;
        }
        String lower = relative.toLowerCase(Locale.ROOT);
        if (glob.startsWith("*.") ) {
            return lower.endsWith(glob.substring(1).toLowerCase(Locale.ROOT));
        }
        return lower.contains(glob.replace("*", "").toLowerCase(Locale.ROOT));
    }

    private static boolean isReviewable(String relative) {
        String lower = relative == null ? "" : relative.toLowerCase(Locale.ROOT).replace('\\', '/');
        // Do not blanket-exclude WEB-INF/lib, vendor or node_modules: bundled
        // first-party plugins and generated adapters frequently live there.
        // Dependency filtering is a reportable exclusion decision, not an
        // inventory shortcut.  The agent can still classify obvious assets
        // below, while source/config/bytecode remains reviewable.
        String name = lower.substring(lower.lastIndexOf('/') + 1);
        if (name.endsWith(".png") || name.endsWith(".jpg") || name.endsWith(".jpeg")
                || name.endsWith(".gif") || name.endsWith(".ico") || name.endsWith(".webp")
                || name.endsWith(".svg") || name.endsWith(".woff") || name.endsWith(".woff2")
                || name.endsWith(".ttf") || name.endsWith(".eot") || name.endsWith(".mp3")
                || name.endsWith(".mp4") || name.endsWith(".avi") || name.endsWith(".mov")
                || name.endsWith(".pdf") || name.endsWith(".zip") || name.endsWith(".jar")
                || name.endsWith(".war") || name.endsWith(".ear") || name.endsWith(".gz")) {
            return false;
        }
        return true;
    }

    private static String searchKey(String kind, String path, String glob) {
        return defaultText(kind, "") + "|" + defaultText(path, "") + "|" + defaultText(glob, "");
    }

    /** Render a search page whose actual end matches the rows delivered. */
    private static SearchPage renderSearchPage(String kind, List<String> values,
                                               int start, int requestedEnd) {
        int total = values == null ? 0 : values.size();
        int safeStart = Math.max(0, Math.min(start, total));
        int candidateEnd = Math.max(safeStart, Math.min(requestedEnd, total));
        if (safeStart == candidateEnd) {
            return new SearchPage(candidateEnd,
                    "[" + kind + " total=" + total + " offset=" + safeStart
                            + " limit=0]\n", false);
        }
        while (candidateEnd > safeStart) {
            String output = renderSearchPageBody(kind, values, safeStart, candidateEnd);
            if (output.length() <= MAX_SEARCH_OUTPUT_CHARS) {
                return new SearchPage(candidateEnd, output, false);
            }
            if (candidateEnd == safeStart + 1) {
                String header = "[" + kind + " total=" + total + " offset=" + safeStart
                        + " limit=1 rowTruncated=true";
                if (safeStart + 1 < total) {
                    header += " nextOffset=" + (safeStart + 1) + " truncated=true";
                }
                header += "]\n";
                // Leave a generous margin for the marker and UTF-8/provider
                // framing; PiAgentLoop applies its own 12k clip later.
                int budget = Math.max(32, MAX_SEARCH_OUTPUT_CHARS - header.length() - 256);
                String row = values.get(safeStart);
                if (row.length() > budget) {
                    row = row.substring(0, budget);
                }
                return new SearchPage(safeStart + 1,
                        header + row + "…[row content truncated]\n", true);
            }
            candidateEnd--;
        }
        return new SearchPage(safeStart, "[" + kind + " total=" + total
                + " offset=" + safeStart + " limit=0 nextOffset=" + safeStart
                + " truncated=true]\n", false);
    }

    private static String renderSearchPageBody(String kind, List<String> values,
                                               int start, int end) {
        int total = values.size();
        StringBuilder out = new StringBuilder();
        out.append('[').append(kind).append(" total=").append(total)
                .append(" offset=").append(start)
                .append(" limit=").append(end - start);
        if (end < total) {
            out.append(" nextOffset=").append(end).append(" truncated=true");
        }
        out.append("]\n");
        for (int i = start; i < end; i++) {
            out.append(values.get(i)).append('\n');
        }
        return out.toString();
    }

    private static String join(List<String> values, String separator) {
        StringBuilder result = new StringBuilder();
        for (String value : values) {
            if (result.length() > 0) {
                result.append(separator);
            }
            result.append(value);
        }
        return result.toString();
    }

    private static String capitalize(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        return value.substring(0, 1).toUpperCase(Locale.ROOT) + value.substring(1);
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value.trim() : fallback;
    }

    private String targetRelative(String path) {
        if (!StringUtils.hasText(path)) {
            return null;
        }
        String trimmed = path.trim().replace('\\', '/');
        if (trimmed.contains("..")) {
            return null;
        }
        if (trimmed.startsWith("/target/")) {
            return trimmed.substring("/target/".length());
        }
        if ("/target".equals(trimmed) || "target".equals(trimmed)) {
            return "";
        }
        return null;
    }

    private String optionalTargetPrefix(String path) {
        if (!StringUtils.hasText(path)) {
            return "";
        }
        String relative = targetRelative(path);
        return relative == null ? "" : relative;
    }

    /**
     * Return a bounded, line-addressable source window.  The header is
     * intentionally plain text so the model can carry the cursor into the
     * next call without having to infer whether a response was clipped.
     */
    private ReadSlice sliceText(String relative, String text, JSONObject args) {
        if (text == null) {
            text = "";
        }
        String[] lines = text.split("\\n", -1);
        int totalLines = lines.length;
        int startLine = Math.max(1, nonNegative(args, "startLine", 1));
        int maxLines = bounded(args, "maxLines", DEFAULT_READ_LINES, 1, MAX_READ_LINES);

        // `offset` is a character cursor.  Do not round it forward to the next
        // line: generated/minified one-line files must be resumable as well.
        int requestedOffset = nonNegative(args, "offset", 0);
        int startIndex = Math.min(totalLines, startLine - 1);
        int intraLineOffset = 0;
        int globalStartOffset = lineStartOffset(lines, startIndex);
        if (requestedOffset > 0) {
            int remaining = requestedOffset;
            startIndex = 0;
            globalStartOffset = 0;
            while (startIndex < totalLines) {
                int width = lines[startIndex].length() + 1;
                if (remaining < width) {
                    intraLineOffset = Math.min(remaining, lines[startIndex].length());
                    globalStartOffset = requestedOffset;
                    break;
                }
                remaining -= width;
                globalStartOffset += width;
                startIndex++;
            }
            if (startIndex >= totalLines) {
                startIndex = totalLines;
                intraLineOffset = 0;
                globalStartOffset = text.length();
            }
        }
        int endIndex = Math.min(totalLines, startIndex + maxLines);
        // PiAgentLoop clips tool messages at 12k characters.  Keep a margin so
        // the cursor header and [NEXT] marker are never clipped away.
        int charLimit = bounded(args, "limit", maxFileChars, 400,
                Math.min(10000, Math.max(400, maxFileChars * 8)));
        StringBuilder body = new StringBuilder();
        int actualEnd = startIndex;
        int cursorOffset = globalStartOffset;
        boolean longLineChunk = false;
        int longLineNumber = 0;
        int longLineStart = 0;
        int longLineEnd = 0;
        int longLineLength = 0;
        // split("\\n", -1) represents an empty file as one empty logical
        // line. Mark that line observed so an empty source/config file can be
        // closed instead of creating permanent false partial debt.
        if (totalLines == 1 && text.length() == 0 && startIndex == 0) {
            actualEnd = 1;
        }
        for (int i = startIndex; i < endIndex; i++) {
            String line = lines[i];
            int from = i == startIndex ? Math.min(intraLineOffset, line.length()) : 0;
            int available = line.length() - from;
            int newlineLength = i < totalLines - 1 ? 1 : 0;
            int extra = available + (i == startIndex ? 0 : 1);
            if (i > startIndex && body.length() + extra > charLimit) {
                break;
            }
            if (i == startIndex && (available > charLimit || from > 0)) {
                // Split (or resume inside) the line and expose a cursor.  This
                // is a resumable chunk, not an unresolved/dead-end read.
                int chunkLength = Math.min(available, charLimit);
                if (chunkLength > 0 && Character.isHighSurrogate(line.charAt(from + chunkLength - 1))) chunkLength--;
                body.append(line, from, from + chunkLength);
                actualEnd = i + 1;
                cursorOffset = globalStartOffset + chunkLength;
                longLineChunk = true;
                longLineNumber = i + 1;
                longLineStart = from;
                longLineEnd = from + chunkLength;
                longLineLength = line.length();
                break;
            }
            if (i > startIndex) {
                body.append('\n');
            }
            if (available > 0) {
                body.append(line, from, line.length());
            }
            actualEnd = i + 1;
            cursorOffset += available + newlineLength;
        }
        boolean more = (longLineChunk && longLineEnd < longLineLength) || actualEnd < totalLines;
        StringBuilder out = new StringBuilder();
        out.append("[read path=/target/").append(relative)
                .append(" lines=").append(startIndex + 1).append('-').append(Math.max(startIndex, actualEnd))
                .append(" totalLines=").append(totalLines)
                .append(" truncated=").append(more).append("]\n");
        out.append(body);
        if (longLineChunk && longLineEnd < longLineLength) {
            out.append("\n[NEXT offset=").append(cursorOffset).append("]\n");
        } else if (more) {
            out.append("\n[NEXT startLine=").append(actualEnd + 1).append("]\n");
        }
        return new ReadSlice(out.toString(), startIndex + 1, actualEnd, totalLines,
                longLineChunk, longLineNumber, longLineStart, longLineEnd, longLineLength,
                body.toString(), globalStartOffset);
    }

    private static int lineStartOffset(String[] lines, int lineIndex) {
        int offset = 0;
        int end = Math.max(0, Math.min(lineIndex, lines == null ? 0 : lines.length));
        for (int i = 0; i < end; i++) {
            offset += lines[i].length() + 1;
        }
        return offset;
    }

    private static int nonNegative(JSONObject args, String key, int fallback) {
        if (args == null) {
            return fallback;
        }
        Integer value = args.getInteger(key);
        return value == null || value.intValue() < 0 ? fallback : value.intValue();
    }

    private static int bounded(JSONObject args, String key, int fallback, int minimum, int maximum) {
        int value = nonNegative(args, key, fallback);
        return Math.max(minimum, Math.min(value, maximum));
    }

    private static byte[] readFileLimited(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return AiMemSourceInventory.readLimited(in, MAX_ARTIFACT_BYTES);
        }
    }

    private static String clip(String text, int maxChars) {
        if (text == null) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars) + "\n/* truncated */";
    }

    private static JSONObject parseArgs(String raw) {
        if (!StringUtils.hasText(raw)) {
            return new JSONObject();
        }
        try {
            JSONObject parsed = JSON.parseObject(raw);
            return parsed == null ? new JSONObject() : parsed;
        } catch (Exception e) {
            JSONObject fallback = new JSONObject();
            fallback.put("raw", raw);
            return fallback;
        }
    }

    private static JSONObject function(String name, String description, JSONObject parameters) {
        JSONObject tool = new JSONObject();
        tool.put("type", "function");
        JSONObject function = new JSONObject();
        function.put("name", name);
        function.put("description", description);
        function.put("parameters", parameters);
        tool.put("function", function);
        return tool;
    }

    private static JSONObject objectProps(String[] required, JSONObject... properties) {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject props = new JSONObject();
        for (int i = 0; i < properties.length; i++) {
            JSONObject property = properties[i];
            String key = property.getString("_name");
            property.remove("_name");
            props.put(key, property);
        }
        schema.put("properties", props);
        if (required != null && required.length > 0) {
            schema.put("required", required);
        }
        return schema;
    }

    private static JSONObject prop(String name, String type, String description) {
        JSONObject property = new JSONObject();
        property.put("_name", name);
        property.put("type", type);
        property.put("description", description);
        return property;
    }

    private static JSONObject enumPropNamed(String name, String description, String... values) {
        JSONObject property = enumProp(description, values);
        property.put("_name", name);
        return property;
    }

    private static JSONObject enumArrayProp(String description, String... values) {
        JSONObject property = stringArrayProp(description);
        JSONObject item = property.getJSONObject("items");
        item.put("enum", new JSONArray(java.util.Arrays.asList(values)));
        return property;
    }

    private static JSONObject stringArrayPropNamed(String name, String description) {
        JSONObject property = stringArrayProp(description);
        property.put("_name", name);
        return property;
    }

    private static JSONObject objectPropNamed(String name, String description) {
        JSONObject property = objectProp(description);
        property.put("_name", name);
        return property;
    }

    private static JSONObject integerProp(String name, String description) {
        JSONObject property = prop(name, "integer", description);
        property.put("minimum", 0);
        return property;
    }

    private static Map<String, String[]> requiredScopeDimensions() {
        Map<String, String[]> result = new LinkedHashMap<String, String[]>();
        result.put("inventory", new String[0]);
        result.put("entrypoints-authz", new String[]{"entries"});
        result.put("injections-dataflow", new String[]{"sinks"});
        result.put("files-boundaries", new String[0]);
        result.put("business-state", new String[]{"branches"});
        result.put("configuration-deployment", new String[0]);
        result.put("sinks-callers", new String[]{"sinks", "callers"});
        result.put("independent-review", new String[]{"entries", "branches", "sinks", "callers"});
        return result;
    }

    /**
     * Keep the tool schema aligned with security-audit/SKILL.md.  The model
     * needs the field contract at tool-call time as well as in the markdown
     * skill; otherwise optional-looking fields are routinely omitted and the
     * Web finding view has to guess defaults.
     */
    private static JSONObject findingsArrayProp() {
        JSONObject property = new JSONObject();
        property.put("_name", "findings");
        property.put("type", "array");
        property.put("description", "Web-displayable audit findings; use an empty array when clean");
        property.put("items", findingSchema());
        return property;
    }

    private static JSONObject auditSummaryProp() {
        JSONObject property = auditSummarySchema();
        property.put("_name", "auditSummary");
        return property;
    }

    private static JSONObject auditPassParameters() {
        JSONObject property = objectProps(new String[]{"passId", "receiptIds", "note"},
                enumPropNamed("passId", "Stable review pass identifier", AUDIT_PASS_IDS),
                stringArrayPropNamed("receiptIds", "Receipt ids returned by find/grep/read"),
                prop("note", "string", "Short evidence note describing what the receipts established"),
                objectPropNamed("counts", "Optional non-negative observed counters"),
                scopeSchema());
        property.put("additionalProperties", Boolean.FALSE);
        JSONObject counts = property.getJSONObject("properties").getJSONObject("counts");
        counts.put("additionalProperties", namedProp("integer", "Non-negative observed count"));
        return property;
    }

    private static JSONObject scopeSchema() {
        JSONObject scope = objectPropNamed("scope", "Read-backed semantic coverage scope");
        JSONObject fields = scope.getJSONObject("properties");
        fields.put("provided", namedProp("boolean", "Runtime marker indicating a supplied scope object"));
        fields.put("dimensions", enumArrayProp("Dimensions explicitly reviewed; empty rows are allowed only after a full review",
                SCOPE_DIMENSIONS));
        fields.put("files", stringArrayProp("Target files included in this pass"));
        fields.put("locations", objectArraySchema("Read-backed source locations"));
        for (String dimension : SCOPE_DIMENSIONS) {
            fields.put(dimension, scopeRowsSchema(dimension));
        }
        scope.put("required", required("dimensions"));
        scope.put("additionalProperties", Boolean.FALSE);
        return scope;
    }

    private static JSONObject scopeRowsSchema(String dimension) {
        JSONObject rows = objectArraySchema("Read-backed " + dimension + " ledger rows");
        JSONObject item = rows.getJSONObject("items");
        JSONObject fields = item.getJSONObject("properties");
        fields.put("id", namedProp("string", "Stable semantic unit id"));
        fields.put("logicalId", namedProp("string", "Stable graph/route id (alias for id)"));
        fields.put("path", namedProp("string", "Target-relative source path"));
        fields.put("file", namedProp("string", "Alias for path"));
        fields.put("line", namedProp("integer", "1-based source line; 0 only for a complete file scope"));
        fields.put("endLine", namedProp("integer", "Inclusive end line"));
        fields.put("state", namedProp("string", "todo/partial/reviewed/blocked"));
        fields.put("kind", namedProp("string", "Semantic unit kind"));
        fields.put("surface", namedProp("string", "HTTP/RPC/MQ/job/CLI/etc. surface"));
        fields.put("sinkFamily", namedProp("string", "Sink/effect family"));
        fields.put("note", namedProp("string", "Why this row is reviewed or unresolved"));
        item.put("required", required("path"));
        return rows;
    }

    private static JSONObject auditSummarySchema() {
        JSONObject property = new JSONObject();
        property.put("type", "object");
        property.put("description", "Required machine-readable file/entry/branch/sink coverage summary");
        JSONObject fields = new JSONObject();
        fields.put("status", enumProp("Coverage status", "COMPLETE", "PARTIAL"));
        fields.put("inventory", summaryCountsSchema("Inventory counts", new String[]{
                "filesDiscovered", "filesReviewed", "filesPartial", "filesSkipped", "filesUnread",
                "artifactsDiscovered", "services"}));
        fields.put("coverage", summaryCountsSchema("Coverage counts", new String[]{
                "entriesDiscovered", "entriesReviewed", "callablesReviewed", "branchesDiscovered",
                "branchesReviewed", "sinksDiscovered", "sinksReviewed", "callersReconciled"}));
        fields.put("unresolved", objectArraySchema("Unresolved coverage debt"));
        fields.put("exclusions", objectArraySchema("Explicitly excluded artifacts and reasons"));
        fields.put("limitations", stringArrayProp("Coverage limitations"));
        fields.put("reviewPasses", stringArrayProp(
                "Completed stable pass ids: inventory, entrypoints-authz, injections-dataflow, "
                        + "files-boundaries, business-state, configuration-deployment, "
                        + "sinks-callers, independent-review"));
        fields.put("passLedger", passLedgerSchema());
        fields.put("semanticCoverage", semanticCoverageSchema());
        fields.put("shardProgress", shardProgressSchema());
        property.put("properties", fields);
        property.put("required", required("status", "inventory", "coverage", "unresolved", "exclusions",
                "limitations", "reviewPasses"));
        return property;
    }

    private static JSONObject semanticCoverageSchema() {
        JSONObject property = objectProp("Runtime correlation between finding locations and read ranges");
        JSONObject fields = property.getJSONObject("properties");
        fields.put("status", enumProp("Evidence correlation status", "CLOSED", "OPEN"));
        fields.put("files", stringArrayProp("Target files referenced by findings and evidence"));
        fields.put("observed", objectProp("Observed evidence location counters"));
        fields.put("unresolved", objectArraySchema("Finding locations not backed by read evidence"));
        property.put("required", required("status", "files", "observed", "unresolved"));
        return property;
    }

    private static JSONObject shardProgressSchema() {
        JSONObject property = objectProp("Deterministic no-tools source-shard progress");
        JSONObject fields = property.getJSONObject("properties");
        JSONObject version = schemaInteger("version", "Shard progress contract version; must be 2");
        JSONArray versions = new JSONArray();
        versions.add(Integer.valueOf(AuditSummaryValidator.SHARD_PROGRESS_VERSION));
        version.put("enum", versions);
        fields.put("version", version);
        fields.put("mode", enumProp("Shard execution mode", "ONE_SHOT"));
        fields.put("status", enumProp("Shard progress status", "RUNNING", "FAILED", "COMPLETE"));
        fields.put("completed", schemaInteger("completed", "Completed shard count"));
        fields.put("total", schemaInteger("total", "Total shard count"));
        fields.put("nextShard", schemaInteger("nextShard", "Next 1-based shard, or 0 when exhausted"));
        fields.put("resumable", namedProp("boolean", "Whether the cursor can resume"));
        fields.put("nextOffset", schemaInteger("nextOffset", "Next candidate offset for a resumable page"));
        fields.put("totalCandidates", schemaInteger("totalCandidates", "Total source candidates in the inventory"));
        fields.put("hasMore", namedProp("boolean", "Whether candidates remain beyond this page"));
        fields.put("inventoryFingerprint", namedProp("string", "Stable source inventory content fingerprint"));
        fields.put("failedShard", schemaInteger("failedShard", "Failed 1-based shard, when any"));
        fields.put("failure", namedProp("string", "Failure reason, when any"));
        fields.put("artifactSha256", namedProp("string", "Artifact identity bound to the cursor"));
        fields.put("shardKeys", stringArrayProp("Stable ordered shard identities"));
        property.put("required", required("version", "mode", "status", "completed", "total",
                "nextShard", "resumable", "nextOffset", "totalCandidates", "hasMore",
                "inventoryFingerprint"));
        property.put("additionalProperties", Boolean.FALSE);
        return property;
    }

    private static JSONObject schemaInteger(String name, String description) {
        JSONObject value = integerProp(name, description);
        value.remove("_name");
        return value;
    }

    private static JSONObject passLedgerSchema() {
        JSONObject property = objectArraySchema("Machine-verifiable pass receipts recorded by audit_pass");
        JSONObject item = property.getJSONObject("items");
        JSONObject fields = item.getJSONObject("properties");
        fields.put("passId", enumProp("Stable pass id", AUDIT_PASS_IDS));
        fields.put("status", enumProp("Receipt status", "COMPLETE", "PARTIAL"));
        fields.put("receiptIds", stringArrayProp("Observed find/grep/read receipt ids"));
        fields.put("paths", stringArrayProp("Target paths covered by receipts"));
        fields.put("operations", namedProp("integer", "Number of observed operations"));
        fields.put("note", namedProp("string", "Evidence note"));
        fields.put("receipts", objectArraySchema("Observed operation receipt details"));
        fields.put("observed", objectProp("Observed receipt/path operation counters"));
        fields.put("counts", objectProp("Observed counters"));
        fields.put("scopeStatus", enumProp("Semantic scope declaration status", "DECLARED", "INCOMPLETE", "MISSING"));
        fields.put("scopeDimensions", enumArrayProp("Semantic dimensions declared by the runtime", SCOPE_DIMENSIONS));
        fields.put("scope", scopeSchema());
        item.put("required", required("passId", "status", "receiptIds", "paths", "operations", "note"));
        return property;
    }

    private static JSONObject summaryCountsSchema(String description, String[] names) {
        JSONObject object = objectProp(description);
        JSONObject fields = object.getJSONObject("properties");
        for (String name : names) {
            JSONObject count = namedProp("integer", "Non-negative " + name);
            count.put("minimum", 0);
            fields.put(name, count);
        }
        object.put("required", required(names));
        return object;
    }

    private static JSONObject findingSchema() {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject properties = new JSONObject();
        properties.put("title", namedProp("string", "Short finding title"));
        properties.put("type", namedProp("string", "Normalized category such as IDOR or ACCESS_CONTROL"));
        properties.put("severity", enumProp("Severity", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"));
        JSONObject file = namedProp("string", "Relative path under /target; no absolute path or .. segment");
        file.put("minLength", 1);
        file.put("pattern", "^(?!/)(?!.*(^|/)\\.\\.(/|$)).+");
        properties.put("file", file);
        JSONObject line = namedProp("integer", "1-based source line; use 0 when unknown");
        line.put("minimum", 0);
        properties.put("line", line);
        properties.put("methodName", namedProp("string", "Method/function name; empty when unknown"));
        properties.put("description", namedProp("string", "Evidence-based explanation of input, checks, sink and impact"));
        properties.put("recommendation", namedProp("string", "Concrete remediation"));
        properties.put("ruleCode", namedProp("string", "Stable English rule identifier"));
        properties.put("proofStatus", enumProp("Evidence verdict", "PROVEN", "CANDIDATE", "SANITIZED", "NOT_REACHABLE", "INCONCLUSIVE"));
        JSONObject confidence = namedProp("number", "Confidence in [0,1]");
        confidence.put("minimum", 0);
        confidence.put("maximum", 1);
        properties.put("confidence", confidence);
        properties.put("evidence", evidenceProp());
        properties.put("httpRequests", httpRequestsProp());
        properties.put("rulePattern", namedProp("string", "Optional sink/entry pattern"));
        properties.put("degradationReason", namedProp("string", "Optional reason evidence or reachability is partial"));
        properties.put("scoreBreakdown", scoreBreakdownProp());
        properties.put("chains", chainArrayProp());
        properties.put("entryReach", entryReachArrayProp());
        schema.put("properties", properties);
        schema.put("required", required("title", "type", "severity", "file", "line", "methodName",
                "description", "recommendation", "ruleCode", "proofStatus", "confidence", "evidence",
                "httpRequests"));
        return schema;
    }

    private static JSONObject evidenceProp() {
        JSONObject property = new JSONObject();
        property.put("description", "Evidence text or an array of structured evidence steps");
        JSONArray alternatives = new JSONArray();
        JSONObject text = namedProp("string", "Evidence text");
        text.put("minLength", 1);
        alternatives.add(text);
        alternatives.add(evidenceStepArraySchema());
        property.put("anyOf", alternatives);
        return property;
    }

    private static JSONObject evidenceStepArraySchema() {
        JSONObject property = new JSONObject();
        property.put("type", "array");
        property.put("minItems", 1);
        property.put("description", "Structured source/data-flow evidence steps");
        property.put("items", evidenceStepSchema());
        return property;
    }

    private static JSONObject evidenceStepSchema() {
        JSONObject step = objectProp("One source, transform, check, or sink step");
        JSONObject properties = step.getJSONObject("properties");
        properties.put("sequence", namedProp("integer", "Step order"));
        properties.put("kind", namedProp("string", "source/transform/check/sink"));
        properties.put("role", namedProp("string", "Evidence role"));
        properties.put("file", namedProp("string", "Relative source path"));
        properties.put("line", namedProp("integer", "Source line"));
        properties.put("methodName", namedProp("string", "Method/function"));
        properties.put("methodSignature", namedProp("string", "Optional signature"));
        properties.put("logicalId", namedProp("string", "Optional graph identifier"));
        properties.put("variable", namedProp("string", "Optional tracked variable"));
        properties.put("taintState", namedProp("string", "Optional taint state"));
        properties.put("description", namedProp("string", "What this step proves"));
        properties.put("attributes", objectProp("Optional step attributes"));
        step.put("required", required("description"));
        return step;
    }

    private static JSONObject httpRequestsProp() {
        JSONObject property = objectArraySchema("HTTP replay packets; empty when no HTTP ingress exists");
        JSONObject items = property.getJSONObject("items");
        JSONObject packetProperties = items.getJSONObject("properties");
        packetProperties.put("raw", namedProp("string", "Complete raw HTTP request"));
        JSONObject verified = namedProp("boolean", "Runtime verification is not model-claimable; omit or use false");
        JSONArray onlyFalse = new JSONArray();
        onlyFalse.add(Boolean.FALSE);
        verified.put("enum", onlyFalse);
        packetProperties.put("verified", verified);
        packetProperties.put("notes", namedProp("string", "Optional replay notes"));
        packetProperties.put("entryLogicalId", namedProp("string", "Optional route/entry identifier"));
        items.put("required", required("raw"));
        return property;
    }

    private static JSONObject scoreBreakdownProp() {
        JSONObject property = objectProp("Optional confidence/path score breakdown");
        JSONObject fields = property.getJSONObject("properties");
        fields.put("totalChains", namedProp("integer", "Total discovered paths"));
        fields.put("totalChainCount", namedProp("integer", "Untruncated total path count"));
        fields.put("completedChains", namedProp("integer", "Fully propagated paths"));
        fields.put("sinkConfirmedChains", namedProp("integer", "Paths whose sink was confirmed"));
        fields.put("base", namedProp("number", "Base confidence factor"));
        fields.put("ratio", namedProp("number", "Propagation ratio factor"));
        fields.put("confirmed", namedProp("boolean", "Whether the selected path was confirmed"));
        return property;
    }

    private static JSONObject chainArrayProp() {
        JSONObject property = objectArraySchema("Optional bounded taint-chain snapshots");
        JSONObject fields = property.getJSONObject("items").getJSONObject("properties");
        fields.put("pathKey", namedProp("string", "Stable path identifier"));
        fields.put("verdict", namedProp("string", "Path evidence verdict"));
        fields.put("nodes", stringArrayProp("Ordered call/data-flow nodes"));
        fields.put("sinkConfirmed", namedProp("boolean", "Whether the sink is confirmed"));
        fields.put("fullyPropagated", namedProp("boolean", "Whether propagation reached the sink"));
        fields.put("brokenHopIndex", namedProp("integer", "First broken hop, when any"));
        fields.put("totalHops", namedProp("integer", "Total hops"));
        fields.put("propagatedHops", namedProp("integer", "Propagated hops"));
        fields.put("propagatedFraction", namedProp("number", "Propagation fraction"));
        fields.put("confidence", namedProp("number", "Path confidence"));
        fields.put("bindingCauses", stringArrayProp("Reasons the path remains bounded"));
        return property;
    }

    private static JSONObject entryReachArrayProp() {
        JSONObject property = objectArraySchema("Optional bounded entry-to-sink reachability chains");
        JSONObject fields = property.getJSONObject("items").getJSONObject("properties");
        fields.put("entryType", namedProp("string", "http/task/cli or other entry kind"));
        fields.put("entryLogicalId", namedProp("string", "Stable entry identifier"));
        fields.put("sinkLogicalId", namedProp("string", "Stable sink identifier"));
        fields.put("depth", namedProp("integer", "Call depth"));
        fields.put("nodes", stringArrayProp("Ordered entry-to-sink nodes"));
        fields.put("polymorphic", namedProp("boolean", "Whether dispatch is polymorphic"));
        fields.put("routeUri", namedProp("string", "Resolved route URI, if known"));
        fields.put("routeHttpMethod", namedProp("string", "Resolved HTTP method, if known"));
        fields.put("routeFramework", namedProp("string", "Route framework, if known"));
        return property;
    }

    private static JSONObject stringArrayProp(String description) {
        JSONObject property = new JSONObject();
        property.put("type", "array");
        property.put("items", namedProp("string", description));
        property.put("description", description);
        return property;
    }

    private static JSONObject objectArraySchema(String description) {
        JSONObject property = new JSONObject();
        property.put("type", "array");
        property.put("description", description);
        property.put("items", objectProp(description));
        return property;
    }

    private static JSONObject objectProp(String description) {
        JSONObject property = new JSONObject();
        property.put("type", "object");
        property.put("description", description);
        property.put("properties", new JSONObject());
        return property;
    }

    private static JSONObject namedProp(String type, String description) {
        JSONObject property = new JSONObject();
        property.put("type", type);
        property.put("description", description);
        return property;
    }

    private static JSONObject enumProp(String description, String... values) {
        JSONObject property = namedProp("string", description);
        JSONArray allowed = new JSONArray();
        for (String value : values) {
            allowed.add(value);
        }
        property.put("enum", allowed);
        return property;
    }

    private static JSONArray required(String... names) {
        JSONArray required = new JSONArray();
        for (String name : names) {
            required.add(name);
        }
        return required;
    }

    private interface FileVisitor {
        boolean visit(String relative, byte[] bytes) throws IOException;
    }

    private static final class ArtifactBytes {
        private final byte[] bytes;
        private final boolean truncated;

        private ArtifactBytes(byte[] bytes, boolean truncated) {
            this.bytes = bytes;
            this.truncated = truncated;
        }
    }

    private static final class LimitedBytes {
        private final byte[] bytes;
        private final boolean truncated;

        private LimitedBytes(byte[] bytes, boolean truncated) {
            this.bytes = bytes;
            this.truncated = truncated;
        }
    }

    private static final class ArtifactCoverageDebt {
        private final String id;
        private final String path;
        private final String reason;
        private final String nextAction;

        private ArtifactCoverageDebt(String id, String path, String reason, String nextAction) {
            this.id = id;
            this.path = path;
            this.reason = reason;
            this.nextAction = nextAction;
        }
    }

    private static final class ReadSlice {
        private final String output;
        private final int startLine;
        private final int endLine;
        private final int totalLines;
        private final boolean longLineChunk;
        private final int longLineNumber;
        private final int longLineStart;
        private final int longLineEnd;
        private final int longLineLength;
        private final String body;
        private final int startOffset;

        private ReadSlice(String output, int startLine, int endLine, int totalLines,
                          boolean longLineChunk, int longLineNumber, int longLineStart,
                          int longLineEnd, int longLineLength, String body, int startOffset) {
            this.output = output;
            this.startLine = startLine;
            this.endLine = endLine;
            this.totalLines = totalLines;
            this.longLineChunk = longLineChunk;
            this.longLineNumber = longLineNumber;
            this.longLineStart = longLineStart;
            this.longLineEnd = longLineEnd;
            this.longLineLength = longLineLength;
            this.body = body;
            this.startOffset = startOffset;
        }
    }

    private static final class ReadCoverage {
        private final List<int[]> ranges = new ArrayList<int[]>();
        private final Map<Integer, List<int[]>> longLineRanges = new HashMap<Integer, List<int[]>>();
        private final Map<Integer, Integer> longLineLengths = new HashMap<Integer, Integer>();
        private int totalLines;

        private void add(int startLine, int endLine, int total) {
            totalLines = Math.max(totalLines, total);
            if (startLine <= 0 || endLine < startLine) {
                return;
            }
            ranges.add(new int[]{startLine, endLine});
        }

        private void addLongLineChunk(int lineNumber, int start, int end, int length, int total) {
            totalLines = Math.max(totalLines, total);
            if (lineNumber <= 0 || start < 0 || end <= start || length <= 0) {
                return;
            }
            List<int[]> chunks = longLineRanges.get(Integer.valueOf(lineNumber));
            if (chunks == null) {
                chunks = new ArrayList<int[]>();
                longLineRanges.put(Integer.valueOf(lineNumber), chunks);
            }
            chunks.add(new int[]{start, Math.min(end, length)});
            longLineLengths.put(Integer.valueOf(lineNumber), Integer.valueOf(length));
        }

        private boolean complete() {
            if (totalLines <= 0 || ranges.isEmpty()) {
                // A file containing only one or more long lines has no normal
                // line-range receipt; evaluate those character ranges below.
                if (totalLines <= 0) {
                    return false;
                }
            }
            Collections.sort(ranges, new java.util.Comparator<int[]>() {
                @Override
                public int compare(int[] left, int[] right) {
                    return Integer.compare(left[0], right[0]);
                }
            });
            for (int line = 1; line <= totalLines; line++) {
                boolean covered = isLongLineComplete(line);
                if (!covered) {
                    for (int[] range : ranges) {
                        if (line >= range[0] && line <= range[1]) {
                            covered = true;
                            break;
                        }
                    }
                }
                if (!covered) {
                    return false;
                }
            }
            return true;
        }

        private boolean coversLine(int lineNumber) {
            if (lineNumber <= 0 || totalLines <= 0 || lineNumber > totalLines) {
                return false;
            }
            if (isLongLineComplete(lineNumber)) {
                return true;
            }
            for (int[] range : ranges) {
                if (lineNumber >= range[0] && lineNumber <= range[1]) {
                    return true;
                }
            }
            return false;
        }

        private boolean isLongLineComplete(int lineNumber) {
            List<int[]> chunks = longLineRanges.get(Integer.valueOf(lineNumber));
            if (chunks == null || chunks.isEmpty()) {
                return false;
            }
            List<int[]> ordered = new ArrayList<int[]>(chunks);
            Collections.sort(ordered, new java.util.Comparator<int[]>() {
                @Override
                public int compare(int[] left, int[] right) {
                    return Integer.compare(left[0], right[0]);
                }
            });
            Integer length = longLineLengths.get(Integer.valueOf(lineNumber));
            if (length == null || length.intValue() <= 0) {
                return false;
            }
            int through = 0;
            for (int[] chunk : ordered) {
                if (chunk[0] > through) {
                    return false;
                }
                through = Math.max(through, chunk[1]);
            }
            return through >= length.intValue();
        }
    }

    private static final class SearchCursor {
        private int nextOffset;
        private boolean sequential = true;
        private boolean complete;
    }

    private static final class SearchPage {
        private final int end;
        private final String output;
        private final boolean rowTruncated;

        private SearchPage(int end, String output, boolean rowTruncated) {
            this.end = end;
            this.output = output;
            this.rowTruncated = rowTruncated;
        }
    }

    private static final class ToolReceipt {
        private final String id;
        private final String kind;
        private final String operationPath;
        private final boolean complete;
        private final String detail;
        private final List<String> paths = new ArrayList<String>();
        private boolean global;
        private String sourceReceiptId;
        private boolean deliveryRetained = true;

        private ToolReceipt(String id, String kind, String operationPath,
                            boolean complete, String detail) {
            this.id = id;
            this.kind = kind;
            this.operationPath = operationPath;
            this.complete = complete;
            this.detail = detail == null ? "" : detail;
        }
    }

    private static final class PassReceipt {
        private final String passId;
        private final List<String> receiptIds = new ArrayList<String>();
        private final Set<String> paths = new LinkedHashSet<String>();
        private final Map<String, Integer> claimedCounts = new LinkedHashMap<String, Integer>();
        private final Map<String, List<Map<String, Object>>> scopeRows = new LinkedHashMap<String, List<Map<String, Object>>>();
        private final Set<String> scopeFiles = new LinkedHashSet<String>();
        private final List<Map<String, Object>> scopeLocations = new ArrayList<Map<String, Object>>();
        private final Set<String> scopeDimensions = new LinkedHashSet<String>();
        private boolean scopeProvided;
        private String note = "";
        private boolean complete;
        private int observedOperations;

        private PassReceipt(String passId) {
            this.passId = passId;
            for (String dimension : SCOPE_DIMENSIONS) {
                scopeRows.put(dimension, new ArrayList<Map<String, Object>>());
            }
        }

        private void mergeScope(ScopeData scope) {
            if (scope == null) {
                return;
            }
            scopeProvided = scopeProvided || scope.provided;
            scopeDimensions.addAll(scope.declaredDimensions);
            scopeFiles.addAll(scope.files);
            scopeLocations.addAll(scope.locations);
            for (String dimension : SCOPE_DIMENSIONS) {
                List<Map<String, Object>> rows = scopeRows.get(dimension);
                List<Map<String, Object>> incoming = scope.rows.get(dimension);
                if (incoming == null) {
                    continue;
                }
                for (Map<String, Object> row : incoming) {
                    String id = String.valueOf(row.get("id"));
                    boolean exists = false;
                    for (Map<String, Object> current : rows) {
                        if (id.equals(String.valueOf(current.get("id")))) {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists) {
                        rows.add(row);
                    }
                }
            }
        }
    }

    private static final class ScopeData {
        private final Map<String, List<Map<String, Object>>> rows = new LinkedHashMap<String, List<Map<String, Object>>>();
        private final Set<String> files = new LinkedHashSet<String>();
        private final List<Map<String, Object>> locations = new ArrayList<Map<String, Object>>();
        private final Set<String> declaredDimensions = new LinkedHashSet<String>();
        private boolean provided;
        private String error;

        private ScopeData() {
            for (String dimension : SCOPE_DIMENSIONS) {
                rows.put(dimension, new ArrayList<Map<String, Object>>());
            }
        }

        private int totalRows() {
            int total = files.size() + locations.size();
            for (List<Map<String, Object>> values : rows.values()) {
                total += values.size();
            }
            return total;
        }
    }
}
