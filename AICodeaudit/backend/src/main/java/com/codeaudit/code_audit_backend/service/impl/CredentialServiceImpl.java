package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.CredentialService;
import com.codeaudit.code_audit_backend.utils.GitAuthenticationSupport;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

@Service
@RequiredArgsConstructor
public class CredentialServiceImpl implements CredentialService {

    private final CredentialRepository credentialRepository;

    @Override
    public List<Credential> getAllCredentials() {
        return credentialRepository.findAll();
    }

    @Override
    public Credential createCredential(Credential credential) {
        normalizeAndValidate(credential);
        return credentialRepository.save(credential);
    }

    @Override
    public Credential updateCredential(Long id, Credential credential) {
        Credential existing = credentialRepository.findById(id).orElse(null);
        if (existing == null) {
            return null;
        }

        existing.setPurpose(credential.getPurpose());
        existing.setKind(credential.getKind());
        existing.setUsername(credential.getUsername());
        // 读取端不再回显密钥，编辑表单提交的空值表示保留原密钥
        existing.setPassword(StringUtils.hasText(credential.getPassword())
                ? credential.getPassword() : existing.getPassword());
        existing.setAccessKey(StringUtils.hasText(credential.getAccessKey())
                ? credential.getAccessKey() : existing.getAccessKey());
        existing.setDefaultRepositoryUrl(credential.getDefaultRepositoryUrl());

        normalizeAndValidate(existing);
        return credentialRepository.save(existing);
    }

    @Override
    public void deleteCredential(Long id) {
        credentialRepository.deleteById(id);
    }

    @Override
    public boolean testGitConnection(Long id, String repositoryUrl) {
        Credential credential = credentialRepository.findById(id).orElse(null);
        if (credential == null) {
            throw new IllegalArgumentException("凭证不存在");
        }

        String resolvedRepositoryUrl = StringUtils.hasText(repositoryUrl)
                ? repositoryUrl.trim()
                : (StringUtils.hasText(credential.getDefaultRepositoryUrl())
                    ? credential.getDefaultRepositoryUrl().trim()
                    : "");
        if (!StringUtils.hasText(resolvedRepositoryUrl)) {
            throw new IllegalArgumentException("仓库地址不能为空");
        }

        String rawUrl = resolvedRepositoryUrl;

        // 先尝试原始地址（公开仓库也可成功）
        if (runGitLsRemote(rawUrl, null)) {
            return true;
        }

        // 私有仓库：根据凭证类型注入认证信息再测试
        Path tempDir = null;
        try {
            tempDir = Files.createTempDirectory("git-credential-test-");
            try (GitAuthenticationSupport.Context auth = GitAuthenticationSupport.build(rawUrl, credential, tempDir)) {
                return runGitLsRemote(auth.getRepositoryUrl(), auth.getEnvironment());
            }
        } catch (IOException e) {
            return false;
        } finally {
            if (tempDir != null) {
                deleteRecursively(tempDir);
            }
        }
    }

    private boolean runGitLsRemote(String repositoryUrl, Map<String, String> environment) {
        ProcessBuilder processBuilder = new ProcessBuilder(
                "git", "ls-remote", repositoryUrl, "HEAD"
        );
        processBuilder.environment().put("GIT_TERMINAL_PROMPT", "0");
        processBuilder.environment().put("GIT_LFS_SKIP_SMUDGE", "1");
        processBuilder.environment().put("GIT_ASKPASS", "echo");
        processBuilder.environment().put("SSH_ASKPASS", "echo");
        if (environment != null && !environment.isEmpty()) {
            processBuilder.environment().putAll(environment);
        }
        processBuilder.redirectErrorStream(true);
        try {
            Process process = processBuilder.start();
            boolean finished = process.waitFor(20, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return false;
            }
            if (process.exitValue() == 0) {
                return true;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                while (reader.readLine() != null) {
                    // consume stream to avoid blocking; no secret logging
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private void normalizeAndValidate(Credential credential) {
        if (!StringUtils.hasText(credential.getPurpose())) {
            throw new IllegalArgumentException("凭证用途不能为空");
        }
        if (!StringUtils.hasText(credential.getKind())) {
            throw new IllegalArgumentException("凭证种类不能为空");
        }

        credential.setPurpose(credential.getPurpose().trim());
        credential.setDefaultRepositoryUrl(StringUtils.hasText(credential.getDefaultRepositoryUrl())
                ? credential.getDefaultRepositoryUrl().trim()
                : null);
        String kind = credential.getKind().trim().toUpperCase(Locale.ROOT);
        credential.setKind(kind);

        if ("PASSWORD".equals(kind)) {
            if (!StringUtils.hasText(credential.getUsername()) || !StringUtils.hasText(credential.getPassword())) {
                throw new IllegalArgumentException("密码凭证必须填写用户名和密码");
            }
            credential.setUsername(credential.getUsername().trim());
            credential.setPassword(credential.getPassword().trim());
            credential.setAccessKey(null);
            return;
        }

        if ("KEY".equals(kind)) {
            if (!StringUtils.hasText(credential.getAccessKey())) {
                throw new IllegalArgumentException("Key凭证必须填写Key");
            }
            credential.setAccessKey(credential.getAccessKey().trim());
            credential.setUsername(null);
            credential.setPassword(null);
            return;
        }

        throw new IllegalArgumentException("凭证种类仅支持 PASSWORD 或 KEY");
    }

    private void deleteRecursively(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try (Stream<Path> stream = Files.walk(path)) {
            stream
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
