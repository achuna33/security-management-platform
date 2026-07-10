package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.service.CredentialService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/credentials")
@RequiredArgsConstructor
public class CredentialController {

    private final CredentialService credentialService;

    @GetMapping
    public ResponseEntity<List<Credential>> getAllCredentials() {
        return ResponseEntity.ok(credentialService.getAllCredentials());
    }

    @PostMapping
    public ResponseEntity<?> createCredential(@RequestBody Credential credential) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(credentialService.createCredential(credential));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorBody(e.getMessage()));
        }
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> updateCredential(@PathVariable Long id, @RequestBody Credential credential) {
        try {
            Credential updated = credentialService.updateCredential(id, credential);
            if (updated == null) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorBody("凭证不存在"));
            }
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorBody(e.getMessage()));
        }
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteCredential(@PathVariable Long id) {
        credentialService.deleteCredential(id);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{id}/test-git-connection")
    public ResponseEntity<?> testGitConnection(@PathVariable Long id, @RequestBody Map<String, String> request) {
        try {
            String repositoryUrl = request.get("repositoryUrl");
            boolean success = credentialService.testGitConnection(id, repositoryUrl);
            Map<String, Object> body = new HashMap<>();
            body.put("success", success);
            body.put("message", success ? "Git 连接测试成功" : "Git 连接测试失败");
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorBody(e.getMessage()));
        }
    }

    private Map<String, String> errorBody(String message) {
        Map<String, String> body = new HashMap<>();
        body.put("message", message);
        return body;
    }
}
