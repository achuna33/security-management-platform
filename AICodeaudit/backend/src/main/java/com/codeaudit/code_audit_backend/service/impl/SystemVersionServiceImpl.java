package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.SystemVersionDTO;
import com.codeaudit.code_audit_backend.service.SystemVersionService;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLConnection;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Properties;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

@Service
public class SystemVersionServiceImpl implements SystemVersionService {

    /** Maven 打包时写进 jar 的元数据；目录 classpath 形态从类加载器读，可执行 jar 形态按文件读。 */
    static final String POM_PROPERTIES_PATH =
            "META-INF/maven/com.codeaudit/code-audit-backend/pom.properties";

    private static final DateTimeFormatter BUILD_TIME_FORMAT = DateTimeFormatter.ISO_LOCAL_DATE_TIME;

    private final SystemVersionDTO version;

    public SystemVersionServiceImpl() {
        this.version = resolve(SystemVersionServiceImpl.class.getProtectionDomain().getCodeSource());
    }

    @Override
    public SystemVersionDTO resolve() {
        return version;
    }

    static SystemVersionDTO resolve(CodeSource codeSource) {
        SystemVersionDTO fromJar = readRunningJar(codeSource == null ? null : codeSource.getLocation());
        if (fromJar != null) {
            return fromJar;
        }
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        return readClassPathPom(loader != null ? loader : SystemVersionServiceImpl.class.getClassLoader());
    }

    /**
     * 部署形态：类来自 Spring Boot 可执行 jar（{@code jar:file:/app/app.jar!/BOOT-INF/classes!/}）。
     * MANIFEST 与 pom.properties 都在 jar 根目录，应用类加载器只看得到 BOOT-INF/classes 与 BOOT-INF/lib，
     * 读不到它们，所以定位到 jar 文件后按 JarFile 读；构建时间取该 jar 文件的修改时间。
     * 不是 jar（IDE / 测试的目录 classpath）或读取失败时返回 null，由调用方退回 classpath 形态。
     */
    static SystemVersionDTO readRunningJar(URL location) {
        Path jar = toJarPath(location);
        if (jar == null || !Files.isRegularFile(jar)) {
            return null;
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            String artifact = null;
            String version = null;
            Manifest manifest = file.getManifest();
            if (manifest != null) {
                Attributes main = manifest.getMainAttributes();
                artifact = trimToNull(main.getValue(Attributes.Name.IMPLEMENTATION_TITLE));
                version = trimToNull(main.getValue(Attributes.Name.IMPLEMENTATION_VERSION));
            }
            if (artifact == null || version == null) {
                Properties pom = readPomProperties(file);
                if (artifact == null) {
                    artifact = trimToNull(pom.getProperty("artifactId"));
                }
                if (version == null) {
                    version = trimToNull(pom.getProperty("version"));
                }
            }
            SystemVersionDTO dto = new SystemVersionDTO();
            dto.setArtifact(artifact);
            dto.setVersion(version);
            dto.setBuildTime(formatBuildTime(Files.getLastModifiedTime(jar).toMillis()));
            return dto;
        } catch (IOException | RuntimeException e) {
            // 版本信息只是展示用途，任何读取失败都不应影响接口可用性
            return null;
        }
    }

    /** {@code jar:file:/app/app.jar!/BOOT-INF/classes!/} 与 {@code file:/app/app.jar} 都归一到 jar 的 Path；非文件协议返回 null。 */
    private static Path toJarPath(URL location) {
        if (location == null) {
            return null;
        }
        String spec;
        if ("jar".equals(location.getProtocol())) {
            // 外层 URL 的 file 部分就是内层 URL
            spec = location.getFile();
            int bang = spec.indexOf('!');
            if (bang >= 0) {
                spec = spec.substring(0, bang);
            }
        } else {
            spec = location.toString();
        }
        if (!spec.startsWith("file:")) {
            return null;
        }
        try {
            return Paths.get(new URI(spec));
        } catch (URISyntaxException | RuntimeException e) {
            return null;
        }
    }

    private static Properties readPomProperties(JarFile file) throws IOException {
        Properties props = new Properties();
        JarEntry entry = file.getJarEntry(POM_PROPERTIES_PATH);
        if (entry != null) {
            try (InputStream in = file.getInputStream(entry)) {
                props.load(in);
            }
        }
        return props;
    }

    /** 非 jar 运行形态（IDE / 测试）：从类加载器读 pom.properties，构建时间取该资源的修改时间。 */
    static SystemVersionDTO readClassPathPom(ClassLoader loader) {
        URL url = loader.getResource(POM_PROPERTIES_PATH);
        if (url == null) {
            return empty();
        }
        try (InputStream in = url.openStream()) {
            Properties props = new Properties();
            props.load(in);
            URLConnection connection = url.openConnection();
            SystemVersionDTO dto = new SystemVersionDTO();
            dto.setArtifact(trimToNull(props.getProperty("artifactId")));
            dto.setVersion(trimToNull(props.getProperty("version")));
            dto.setBuildTime(formatBuildTime(connection.getLastModified()));
            return dto;
        } catch (IOException | RuntimeException e) {
            // 版本信息只是展示用途，任何读取失败都不应影响接口可用性
            return empty();
        }
    }

    private static String formatBuildTime(long epochMillis) {
        if (epochMillis <= 0L) {
            return null;
        }
        return BUILD_TIME_FORMAT.format(Instant.ofEpochMilli(epochMillis).atZone(ZoneId.systemDefault()));
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static SystemVersionDTO empty() {
        return new SystemVersionDTO();
    }
}
