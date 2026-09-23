package com.codeaudit.javaanalysisworker.analysis;

import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepConfidenceScaleTest {

    @Test
    void provenWithDataflowSourcePinsTracedOne() {
        Map<String, Object> source = new LinkedHashMap<String, Object>();
        source.put("kind", "dataflow_source");
        assertEquals(1.0d, JavaDeepAnalyzer.tracedOrStatic("PROVEN", Collections.singletonList(source)), 0.0001d);
        assertTrue(JavaDeepAnalyzer.hasDataflowSource(Collections.singletonList(source)));
    }

    @Test
    void provenWithSourceHintStaysStatic095() {
        Map<String, Object> hint = new LinkedHashMap<String, Object>();
        hint.put("kind", "source_hint");
        assertEquals(0.95d, JavaDeepAnalyzer.tracedOrStatic("PROVEN", Collections.singletonList(hint)), 0.0001d);
        assertFalse(JavaDeepAnalyzer.hasDataflowSource(Collections.singletonList(hint)));
    }

    @Test
    void summarySinkWithoutDataflowSourceStaysStatic095() {
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        sink.put("kind", "dataflow_sink");
        List<Map<String, Object>> evidence = Collections.singletonList(sink);
        assertEquals(0.95d, JavaDeepAnalyzer.tracedOrStatic("PROVEN", evidence), 0.0001d);
    }

    @Test
    void candidateIgnoresDataflowSourceKind() {
        Map<String, Object> source = new LinkedHashMap<String, Object>();
        source.put("kind", "dataflow_source");
        assertEquals(0.45d, JavaDeepAnalyzer.tracedOrStatic("CANDIDATE", Collections.singletonList(source)), 0.0001d);
    }
}
