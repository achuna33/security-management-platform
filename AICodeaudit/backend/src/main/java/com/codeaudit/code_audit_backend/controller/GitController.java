package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.GitSourceService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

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
            return ResponseEntity.badRequest().body(errorBody(e.getMessage()));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorBody(e.getMessage()));
        }
    }

    private Map<String, String> errorBody(String message) {
        Map<String, String> body = new HashMap<>();
        body.put("message", message);
        return body;
    }
}
