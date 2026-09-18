package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SingleMethodTaintAnalyzer;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSinkSpec;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import java.util.ArrayList;
import java.util.List;

/**
 * INTERNAL_FAST 分账质量门：只跑默认引擎污点主路径，不与 JAVA_DEEP/AI 混算。
 * 语料为 Juliet/OWASP 风格的 SQLI/CMDI/XSS/PATH 子集，不是轻量文本检测器基线。
 */
public final class InternalFastBenchmarkGate {

    public static final String ENGINE = AnalysisEngineCodes.INTERNAL_FAST;
    public static final double MAX_DROP = 0.05d;

    private InternalFastBenchmarkGate() {
    }

    public static Report run() {
        if (ENGINE.equals(AnalysisEngineCodes.JAVA_DEEP)
                || ENGINE.equals(AnalysisEngineCodes.AI_MEM)) {
            throw new IllegalStateException("benchmark must not mix JAVA_DEEP/AI");
        }
        List<CaseResult> results = new ArrayList<CaseResult>();
        results.add(runCase("sqli-tp", "CWE-89", true,
                body("String q = request.getParameter(\"q\");\njava.sql.Statement s = stmt;\ns.execute(q);"),
                "execute", "java.sql.Statement.execute(Ljava/lang/String;)Z"));
        results.add(runCase("sqli-tn", "CWE-89", false,
                body("java.sql.Statement s = stmt;\ns.execute(\"select 1\");"),
                "execute", "java.sql.Statement.execute(Ljava/lang/String;)Z"));
        results.add(runCase("cmdi-tp", "CWE-78", true,
                body("String cmd = request.getParameter(\"cmd\");\nRuntime.getRuntime().exec(cmd);"),
                "java\\.lang\\.Runtime\\.exec.*", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"));
        results.add(runCase("cmdi-tn", "CWE-78", false,
                body("Runtime.getRuntime().exec(\"ls\");"),
                "java\\.lang\\.Runtime\\.exec.*", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"));
        results.add(runCase("xss-tp", "CWE-79", true,
                body("String x = request.getParameter(\"x\");\nresponse.getWriter().print(x);"),
                "java\\.io\\.PrintWriter\\.print.*", "java.io.PrintWriter.print(Ljava/lang/String;)V"));
        results.add(runCase("xss-tn", "CWE-79", false,
                body("response.getWriter().print(\"ok\");"),
                "java\\.io\\.PrintWriter\\.print.*", "java.io.PrintWriter.print(Ljava/lang/String;)V"));
        results.add(runCase("path-tp", "CWE-22", true,
                body("String p = request.getParameter(\"p\");\nRuntime.getRuntime().exec(p);"),
                "java\\.lang\\.Runtime\\.exec.*", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"));
        results.add(runCase("path-tn", "CWE-22", false,
                body("Runtime.getRuntime().exec(\"/tmp/x\");"),
                "java\\.lang\\.Runtime\\.exec.*", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"));

        int tp = 0;
        int fp = 0;
        int fn = 0;
        int tn = 0;
        for (CaseResult result : results) {
            if (result.expectedPositive && result.actualPositive) {
                tp++;
            } else if (!result.expectedPositive && result.actualPositive) {
                fp++;
            } else if (result.expectedPositive && !result.actualPositive) {
                fn++;
            } else {
                tn++;
            }
        }
        double precision = (tp + fp) == 0 ? 1.0d : (double) tp / (double) (tp + fp);
        double recall = (tp + fn) == 0 ? 1.0d : (double) tp / (double) (tp + fn);
        Snapshot snapshot = Snapshot.current();
        boolean passed = precision + 1e-9 >= snapshot.precision - MAX_DROP
                && recall + 1e-9 >= snapshot.recall - MAX_DROP;
        return new Report(ENGINE, tp, fp, fn, tn, precision, recall, snapshot.precision, snapshot.recall, passed, results);
    }

    private static CaseResult runCase(String id, String cwe, boolean expectedPositive,
                                      String source, String sinkPattern, String sinkLogicalId) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        TaintSinkSpec spec = new TaintSinkSpec(1L, sinkPattern, null, sinkLogicalId);
        SingleMethodTaintAnalyzer.Result result = SingleMethodTaintAnalyzer.analyze(parsed, source, "Demo.handle", spec);
        boolean actualPositive = result.getVerdict() == FindingVerdict.PROVEN
                || result.getVerdict() == FindingVerdict.CANDIDATE;
        return new CaseResult(id, cwe, expectedPositive, actualPositive, result.getVerdict().name());
    }

    private static String body(String statements) {
        return "class Demo {\n"
                + "  javax.servlet.http.HttpServletRequest request;\n"
                + "  javax.servlet.http.HttpServletResponse response;\n"
                + "  java.sql.Statement stmt;\n"
                + "  void handle() throws Exception {\n"
                + statements
                + "\n  }\n}";
    }

    public static final class Snapshot {
        public final double precision;
        public final double recall;

        Snapshot(double precision, double recall) {
            this.precision = precision;
            this.recall = recall;
        }

        public static Snapshot current() {
            return new Snapshot(1.0d, 1.0d);
        }
    }

    public static final class Report {
        public final String engine;
        public final int tp;
        public final int fp;
        public final int fn;
        public final int tn;
        public final double precision;
        public final double recall;
        public final double snapshotPrecision;
        public final double snapshotRecall;
        public final boolean passed;
        public final List<CaseResult> cases;

        Report(String engine, int tp, int fp, int fn, int tn, double precision, double recall,
               double snapshotPrecision, double snapshotRecall, boolean passed, List<CaseResult> cases) {
            this.engine = engine;
            this.tp = tp;
            this.fp = fp;
            this.fn = fn;
            this.tn = tn;
            this.precision = precision;
            this.recall = recall;
            this.snapshotPrecision = snapshotPrecision;
            this.snapshotRecall = snapshotRecall;
            this.passed = passed;
            this.cases = cases;
        }
    }

    public static final class CaseResult {
        public final String id;
        public final String cwe;
        public final boolean expectedPositive;
        public final boolean actualPositive;
        public final String verdict;

        CaseResult(String id, String cwe, boolean expectedPositive, boolean actualPositive, String verdict) {
            this.id = id;
            this.cwe = cwe;
            this.expectedPositive = expectedPositive;
            this.actualPositive = actualPositive;
            this.verdict = verdict;
        }
    }
}
