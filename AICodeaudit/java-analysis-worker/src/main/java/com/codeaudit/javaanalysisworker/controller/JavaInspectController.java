package com.codeaudit.javaanalysisworker.controller;

import com.codeaudit.javaanalysisworker.inspect.InspectAstRequest;
import com.codeaudit.javaanalysisworker.inspect.InspectAstResponse;
import com.codeaudit.javaanalysisworker.inspect.InspectCpgResponse;
import com.codeaudit.javaanalysisworker.inspect.JavaInspectAstService;
import com.codeaudit.javaanalysisworker.inspect.JavaInspectCpgService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/worker/v1/inspect")
public class JavaInspectController {

    private final JavaInspectAstService javaInspectAstService;
    private final JavaInspectCpgService javaInspectCpgService;

    public JavaInspectController(JavaInspectAstService javaInspectAstService,
                                 JavaInspectCpgService javaInspectCpgService) {
        this.javaInspectAstService = javaInspectAstService;
        this.javaInspectCpgService = javaInspectCpgService;
    }

    @PostMapping("/ast")
    public InspectAstResponse ast(@RequestBody(required = false) InspectAstRequest request) {
        String entryName = request == null ? null : request.getEntryName();
        String classBytes = request == null ? null : request.getClassBytesBase64();
        if (classBytes != null && !classBytes.trim().isEmpty()) {
            return javaInspectAstService.inspectClassBytesBase64(entryName, classBytes);
        }
        String sourceText = request == null ? null : request.getSourceText();
        return javaInspectAstService.inspect(entryName, sourceText);
    }

    @PostMapping("/syntax-tree")
    public InspectAstResponse syntaxTree(@RequestBody(required = false) InspectAstRequest request) {
        String entryName = request == null ? null : request.getEntryName();
        String sourceText = request == null ? null : request.getSourceText();
        return javaInspectAstService.inspectSyntaxTree(entryName, sourceText);
    }

    @PostMapping("/cpg")
    public InspectCpgResponse cpg(@RequestBody(required = false) InspectAstRequest request) {
        String entryName = request == null ? null : request.getEntryName();
        String classBytes = request == null ? null : request.getClassBytesBase64();
        if (classBytes != null && !classBytes.trim().isEmpty()) {
            return javaInspectCpgService.inspectClassBytesBase64(entryName, classBytes);
        }
        String sourceText = request == null ? null : request.getSourceText();
        return javaInspectCpgService.inspect(entryName, sourceText);
    }
}
