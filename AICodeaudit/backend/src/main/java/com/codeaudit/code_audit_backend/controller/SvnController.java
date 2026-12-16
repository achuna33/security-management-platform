package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.service.SvnSourceService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** SVN 版本路径候选（trunk / branches/* / tags/*），契约与 /api/git/branches 同形。 */
@RestController
@RequestMapping("/api/svn")
@RequiredArgsConstructor
public class SvnController {

    private final SvnSourceService svnSourceService;

    @GetMapping("/branches")
    public ResponseEntity<?> listVersionPaths(@RequestParam String url,
                                              @RequestParam(required = false) Long credentialId) {
        try {
            List<String> paths = svnSourceService.listVersionPaths(url, credentialId);
            return ResponseEntity.ok(paths);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (IllegalStateException e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, e.getMessage(), null));
        }
    }
}
