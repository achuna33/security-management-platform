package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.CredentialService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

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
        existing.setPassword(credential.getPassword());
        existing.setAccessKey(credential.getAccessKey());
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

        String kind = credential.getKind() == null ? "" : credential.getKind().trim().toUpperCase(Locale.ROOT);
        String rawUrl = resolvedRepositoryUrl;

        // 先尝试原始地址（公开仓库也可成功）
        if (runGitLsRemote(rawUrl)) {
            return true;
        }

        // 私有仓库：根据凭证类型注入认证信息再测试
        if ("PASSWORD".equals(kind)) {
            String authUrl = buildPasswordAuthUrl(rawUrl, credential.getUsername(), credential.getPassword());
            return StringUtils.hasText(authUrl) && runGitLsRemote(authUrl);
        }
        if ("KEY".equals(kind)) {
            String authUrl = buildKeyAuthUrl(rawUrl, credential.getAccessKey());
            return StringUtils.hasText(authUrl) && runGitLsRemote(authUrl);
        }
        return false;
    }

    private boolean runGitLsRemote(String repositoryUrl) {
        ProcessBuilder processBuilder = new ProcessBuilder(
                "git", "ls-remote", repositoryUrl, "HEAD"
        );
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

    private String buildPasswordAuthUrl(String rawUrl, String username, String password) {
        if (!StringUtils.hasText(rawUrl) || !StringUtils.hasText(username) || !StringUtils.hasText(password)) {
            return null;
        }
        if (!(rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
            return null;
        }
        String encodedUser;
        String encodedPass;
        try {
            encodedUser = URLEncoder.encode(username.trim(), "UTF-8");
            encodedPass = URLEncoder.encode(password.trim(), "UTF-8");
        } catch (Exception e) {
            return null;
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        return protocol + encodedUser + ":" + encodedPass + "@" + rest;
    }

    private String buildKeyAuthUrl(String rawUrl, String accessKey) {
        if (!StringUtils.hasText(rawUrl) || !StringUtils.hasText(accessKey)) {
            return null;
        }
        if (!(rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
            return null;
        }
        String encodedKey;
        try {
            encodedKey = URLEncoder.encode(accessKey.trim(), "UTF-8");
        } catch (Exception e) {
            return null;
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        // 常见 token 认证形式：oauth2:<token>@host/path.git
        return protocol + "oauth2:" + encodedKey + "@" + rest;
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
}
