package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.service.CredentialService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Git/云平台凭证管理。凭证含密码与 SSH 私钥等机密，仅限管理员管理；
 * 读取端不回显密码/Key（实体字段 WRITE_ONLY），编辑时空值表示保留原密钥。
 */
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
@RestController
@RequestMapping("/api/credentials")
@RequiredArgsConstructor
public class CredentialController {

    private final CredentialService credentialService;

    /**
     * 凭证列表：与类级注解一致，仅管理员可读。
     * TODO-241（运维验收 OPS-30）：此前为「登录即可读」，但前端用到凭证选择器的页面
     *（应用列表、项目配置、平台设置）都在管理员菜单内，普通用户没有消费方，故收回。
     * 机密字段已 WRITE_ONLY 不回显；写操作（增删改）同样限管理员。
     */
    @GetMapping
    public ResponseEntity<List<Credential>> getAllCredentials() {
        return ResponseEntity.ok(credentialService.getAllCredentials());
    }

    @PostMapping
    public ResponseEntity<?> createCredential(@RequestBody Credential credential) {
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(credentialService.createCredential(credential));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    @PutMapping("/{id}")
    public ResponseEntity<?> updateCredential(@PathVariable Long id, @RequestBody Credential credential) {
        try {
            Credential updated = credentialService.updateCredential(id, credential);
            if (updated == null) {
                return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                        .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, "凭证不存在", null));
            }
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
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
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }
}
