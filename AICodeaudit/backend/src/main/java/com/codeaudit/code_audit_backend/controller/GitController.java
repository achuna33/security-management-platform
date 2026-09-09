package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.GitSourceService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/git")
@RequiredArgsConstructor
public class GitController {

    private final GitSourceService gitSourceService;

    @GetMapping("/branches")
    public ResponseEntity<?> listBranches(@RequestParam String gitUrl,
                                          @RequestParam(required = false) Long credentialId) {
        try {
            List<String> branches = gitSourceService.listRemoteBranches(gitUrl, credentialId);
            return ResponseEntity.ok(branches);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, e.getMessage(), null));
        }
    }
}
