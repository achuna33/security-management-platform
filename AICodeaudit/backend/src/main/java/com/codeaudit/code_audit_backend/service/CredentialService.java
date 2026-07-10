package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.Credential;

import java.util.List;

public interface CredentialService {
    List<Credential> getAllCredentials();

    Credential createCredential(Credential credential);

    Credential updateCredential(Long id, Credential credential);

    void deleteCredential(Long id);

    boolean testGitConnection(Long id, String repositoryUrl);
}
