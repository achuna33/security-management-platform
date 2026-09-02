package com.codeaudit.javaanalysisworker.controller;

import com.codeaudit.javaanalysisworker.analysis.JavaDeepAnalyzer;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/worker/v1/rule-preview")
public class JavaAnalysisWorkerPreviewController {

    private final JavaDeepAnalyzer javaDeepAnalyzer;

    public JavaAnalysisWorkerPreviewController(JavaDeepAnalyzer javaDeepAnalyzer) {
        this.javaDeepAnalyzer = javaDeepAnalyzer;
    }

    @PostMapping
    public AnalysisResult preview(@RequestBody AnalysisRequest request) {
        try {
            AnalysisResult result = javaDeepAnalyzer.analyze(request);
            result.setState(AnalysisState.COMPLETED);
            return result;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "JavaDeep 规则试跑失败: " + e.getMessage(), e);
        }
    }
}
