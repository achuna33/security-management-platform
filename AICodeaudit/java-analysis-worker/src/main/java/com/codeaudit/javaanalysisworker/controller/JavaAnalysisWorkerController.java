package com.codeaudit.javaanalysisworker.controller;

import com.codeaudit.javaanalysisworker.common.WorkerErrorCode;
import com.codeaudit.javaanalysisworker.common.WorkerHttpException;
import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import com.codeaudit.javaanalysisworker.service.AnalysisRunStore;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/worker/v1/analysis-runs")
public class JavaAnalysisWorkerController {

    private final AnalysisRunStore analysisRunStore;

    public JavaAnalysisWorkerController(AnalysisRunStore analysisRunStore) {
        this.analysisRunStore = analysisRunStore;
    }

    @PostMapping
    public AnalysisHandle submit(@Valid @RequestBody AnalysisRequest request) {
        return analysisRunStore.submit(request);
    }

    @GetMapping("/{analysisRunId}")
    public AnalysisStatus query(@PathVariable String analysisRunId) {
        return analysisRunStore.status(analysisRunId);
    }

    @PostMapping("/{analysisRunId}/cancel")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void cancel(@PathVariable String analysisRunId) {
        analysisRunStore.cancel(analysisRunId);
    }

    @GetMapping("/{analysisRunId}/result")
    public AnalysisResult result(@PathVariable String analysisRunId) {
        AnalysisResult result = analysisRunStore.result(analysisRunId);
        if (result == null) {
            throw new WorkerHttpException(WorkerErrorCode.WORKER_RESULT_NOT_READY,
                    "analysis run not completed");
        }
        return result;
    }
}
