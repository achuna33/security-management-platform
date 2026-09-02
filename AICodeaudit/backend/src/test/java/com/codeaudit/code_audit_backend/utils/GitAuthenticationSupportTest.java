package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.entity.Credential;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GitAuthenticationSupportTest {

    @TempDir
    Path tempDir;

    @Test
    void detectsHttpAndSshRepositoryUrls() {
        assertTrue(GitAuthenticationSupport.isHttpUrl("https://github.com/org/repo.git"));
        assertTrue(GitAuthenticationSupport.isSshUrl("git@github.com:org/repo.git"));
        assertTrue(GitAuthenticationSupport.isSshUrl("ssh://git@github.com/org/repo.git"));
        assertFalse(GitAuthenticationSupport.isSshUrl("https://github.com/org/repo.git"));
    }

    @Test
    void passwordCredentialInjectsHttpBasicAuth() throws Exception {
        Credential credential = new Credential();
        credential.setKind("PASSWORD");
        credential.setUsername("dev user");
        credential.setPassword("p@ss");

        try (GitAuthenticationSupport.Context context = GitAuthenticationSupport.build(
                "https://git.example.com/org/repo.git", credential, tempDir)) {
            assertEquals("https://dev+user:p%40ss@git.example.com/org/repo.git", context.getRepositoryUrl());
            assertTrue(context.getEnvironment().isEmpty());
        }
    }

    @Test
    void keyCredentialInjectsSshCommandForSshUrl() throws Exception {
        Credential credential = new Credential();
        credential.setKind("KEY");
        credential.setAccessKey("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----");

        try (GitAuthenticationSupport.Context context = GitAuthenticationSupport.build(
                "git@git.example.com:org/repo.git", credential, tempDir)) {
            assertEquals("git@git.example.com:org/repo.git", context.getRepositoryUrl());
            String sshCommand = context.getEnvironment().get("GIT_SSH_COMMAND");
            assertTrue(sshCommand.contains("ssh -i "));
            assertTrue(sshCommand.contains("IdentitiesOnly=yes"));
            assertTrue(sshCommand.contains("BatchMode=yes"));
        }
    }

    @Test
    void passwordCredentialRejectsSshUrl() {
        Credential credential = new Credential();
        credential.setKind("PASSWORD");
        credential.setUsername("git");
        credential.setPassword("secret");

        assertThrows(IllegalArgumentException.class, () -> GitAuthenticationSupport.build(
                "git@git.example.com:org/repo.git", credential, tempDir));
    }
}
