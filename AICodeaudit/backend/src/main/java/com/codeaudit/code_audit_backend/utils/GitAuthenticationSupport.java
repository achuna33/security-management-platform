package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.entity.Credential;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Builds non-interactive Git authentication context for HTTP(S) and SSH remotes.
 */
public final class GitAuthenticationSupport {

    private GitAuthenticationSupport() {
    }

    public static Context build(String rawUrl, Credential credential, Path tempDir) throws IOException {
        if (!StringUtils.hasText(rawUrl)) {
            throw new IllegalArgumentException("Git仓库地址不能为空");
        }
        String normalizedUrl = rawUrl.trim();
        if (credential == null) {
            return Context.plain(normalizedUrl);
        }

        String kind = credential.getKind() == null ? "" : credential.getKind().trim().toUpperCase(Locale.ROOT);
        if ("PASSWORD".equals(kind)) {
            if (!StringUtils.hasText(credential.getUsername()) || !StringUtils.hasText(credential.getPassword())) {
                throw new IllegalArgumentException("密码凭证必须包含用户名和密码");
            }
            if (isSshUrl(normalizedUrl)) {
                throw new IllegalArgumentException("SSH Git地址不支持用户名密码凭证，请使用Key凭证（SSH私钥）或服务器SSH Agent");
            }
            return Context.plain(buildPasswordAuthUrl(normalizedUrl, credential.getUsername(), credential.getPassword()));
        }

        if ("KEY".equals(kind)) {
            if (!StringUtils.hasText(credential.getAccessKey())) {
                throw new IllegalArgumentException("Key凭证必须包含AccessKey");
            }
            if (isSshUrl(normalizedUrl)) {
                return buildSshKeyContext(normalizedUrl, credential.getAccessKey(), tempDir);
            }
            return Context.plain(buildHttpTokenAuthUrl(normalizedUrl, credential.getAccessKey()));
        }

        throw new IllegalArgumentException("不支持的凭证类型: " + kind);
    }

    public static boolean isHttpUrl(String url) {
        return StringUtils.hasText(url)
                && (url.trim().startsWith("http://") || url.trim().startsWith("https://"));
    }

    public static boolean isSshUrl(String url) {
        if (!StringUtils.hasText(url)) {
            return false;
        }
        String value = url.trim();
        if (value.startsWith("ssh://")) {
            return true;
        }
        if (isHttpUrl(value)) {
            return false;
        }
        int at = value.indexOf('@');
        int colon = value.indexOf(':');
        int slash = value.indexOf('/');
        return at > 0 && colon > at && (slash < 0 || colon < slash);
    }

    private static Context buildSshKeyContext(String rawUrl, String privateKey, Path tempDir) throws IOException {
        if (tempDir == null) {
            tempDir = Files.createTempDirectory("git-ssh-auth-");
        } else {
            Files.createDirectories(tempDir);
        }
        Path keyFile = Files.createTempFile(tempDir, "git-ssh-key-", ".pem");
        Files.write(keyFile, normalizePrivateKey(privateKey).getBytes(StandardCharsets.UTF_8));
        setOwnerOnlyPermissions(keyFile);

        Path knownHosts = Files.createTempFile(tempDir, "git-known-hosts-", ".tmp");
        setOwnerOnlyPermissions(knownHosts);

        Map<String, String> env = new HashMap<>();
        env.put("GIT_SSH_COMMAND",
                "ssh -i " + shellQuote(keyFile.toString())
                        + " -o IdentitiesOnly=yes"
                        + " -o BatchMode=yes"
                        + " -o StrictHostKeyChecking=no"
                        + " -o UserKnownHostsFile=" + shellQuote(knownHosts.toString())
                        + " -o ConnectTimeout=30"
                        + " -o ServerAliveInterval=30");
        return new Context(rawUrl, env, keyFile, knownHosts);
    }

    private static String buildPasswordAuthUrl(String rawUrl, String username, String password) {
        if (!isHttpUrl(rawUrl)) {
            throw new IllegalArgumentException("用户名密码凭证仅支持HTTP/HTTPS Git地址");
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        return protocol
                + urlEncode(username.trim())
                + ":"
                + urlEncode(password.trim())
                + "@"
                + rest;
    }

    private static String buildHttpTokenAuthUrl(String rawUrl, String accessKey) {
        if (!isHttpUrl(rawUrl)) {
            throw new IllegalArgumentException("Key凭证用于非SSH地址时仅支持HTTP/HTTPS Git地址");
        }
        String protocol = rawUrl.startsWith("https://") ? "https://" : "http://";
        String rest = rawUrl.substring(protocol.length());
        return protocol + "oauth2:" + urlEncode(accessKey.trim()) + "@" + rest;
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8");
        } catch (Exception e) {
            throw new IllegalArgumentException("凭证编码失败");
        }
    }

    private static String normalizePrivateKey(String privateKey) {
        String normalized = privateKey.trim().replace("\r\n", "\n").replace('\r', '\n');
        if (!normalized.endsWith("\n")) {
            normalized += "\n";
        }
        return normalized;
    }

    private static void setOwnerOnlyPermissions(Path file) {
        try {
            Set<PosixFilePermission> permissions = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            );
            Files.setPosixFilePermissions(file, permissions);
        } catch (Exception ignored) {
            // Windows and some filesystems do not support POSIX permissions.
        }
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\"'\"'") + "'";
    }

    public static final class Context implements AutoCloseable {
        private final String repositoryUrl;
        private final Map<String, String> environment;
        private final Path keyFile;
        private final Path knownHostsFile;

        private Context(String repositoryUrl, Map<String, String> environment, Path keyFile, Path knownHostsFile) {
            this.repositoryUrl = repositoryUrl;
            this.environment = environment == null
                    ? Collections.<String, String>emptyMap()
                    : Collections.unmodifiableMap(new HashMap<String, String>(environment));
            this.keyFile = keyFile;
            this.knownHostsFile = knownHostsFile;
        }

        private static Context plain(String repositoryUrl) {
            return new Context(repositoryUrl, Collections.<String, String>emptyMap(), null, null);
        }

        public String getRepositoryUrl() {
            return repositoryUrl;
        }

        public Map<String, String> getEnvironment() {
            return environment;
        }

        @Override
        public void close() {
            deleteQuietly(keyFile);
            deleteQuietly(knownHostsFile);
        }

        private void deleteQuietly(Path path) {
            if (path == null) {
                return;
            }
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignored) {
            }
        }
    }
}
