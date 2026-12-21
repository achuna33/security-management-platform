package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/system")
@RequiredArgsConstructor
public class UiConfigController {

    public static final String DEFAULT_SKIN_KEY = "ui.defaultSkin";
    public static final String SYSTEM_TITLE_KEY = "ui.systemTitle";
    public static final String SYSTEM_ICON_KEY = "ui.systemIcon";

    public static final String DEFAULT_SYSTEM_TITLE = "随影·代码审计系统";
    public static final String DEFAULT_SYSTEM_ICON = "/system-icon.png";
    public static final String CUSTOM_SYSTEM_ICON = "/api/system/ui-icon";

    private static final long MAX_ICON_BYTES = 2L * 1024L * 1024L;
    private static final String BRANDING_DIR = "branding";
    private static final String BRANDING_ICON_BASENAME = "system-icon";

    private final SystemSettingService systemSettingService;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    /**
     * 公开读取 UI 配置（登录页/首次访问使用系统默认皮肤与品牌信息）
     */
    @GetMapping("/ui-config")
    public ResponseEntity<Map<String, String>> getUiConfig() {
        Map<String, String> body = new HashMap<String, String>();
        body.put("defaultSkin", resolveDefaultSkin());
        body.put("systemTitle", resolveSystemTitle());
        body.put("systemIconUrl", resolveSystemIconUrl());
        return ResponseEntity.ok(body);
    }

    /**
     * 公开读取自定义系统图标
     */
    @GetMapping("/ui-icon")
    public ResponseEntity<Resource> getSystemIcon() throws IOException {
        Path iconPath = resolveCustomIconPath();
        if (iconPath == null || !Files.isRegularFile(iconPath)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        Resource resource = new UrlResource(iconPath.toUri());
        String contentType = Files.probeContentType(iconPath);
        if (contentType == null) {
            contentType = MediaType.APPLICATION_OCTET_STREAM_VALUE;
        }
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(contentType))
                .header(HttpHeaders.CACHE_CONTROL, "public, max-age=3600")
                .body(resource);
    }

    /**
     * 上传系统图标（PNG/JPG/GIF/WebP/SVG，最大 2MB）
     */
    @PostMapping("/ui-icon")
    public ResponseEntity<?> uploadSystemIcon(@RequestParam("file") MultipartFile file)
            throws IOException {
        if (file == null || file.isEmpty()) {
            return badRequest(ErrorCode.BAD_REQUEST, "请选择要上传的图标文件");
        }
        if (file.getSize() > MAX_ICON_BYTES) {
            return badRequest(ErrorCode.PAYLOAD_TOO_LARGE, "图标文件不能超过 2MB");
        }
        String originalName = file.getOriginalFilename();
        String extension = resolveSafeImageExtension(originalName, file.getContentType());
        if (extension == null) {
            return badRequest(ErrorCode.UNSUPPORTED_MEDIA_TYPE, "仅支持 PNG、JPG、GIF、WebP 或 SVG 格式");
        }

        Path brandingDir = Paths.get(uploadFilePath, BRANDING_DIR);
        Files.createDirectories(brandingDir);
        clearExistingCustomIcons(brandingDir);

        Path target = brandingDir.resolve(BRANDING_ICON_BASENAME + extension);
        Files.copy(file.getInputStream(), target, StandardCopyOption.REPLACE_EXISTING);

        saveSetting(SYSTEM_ICON_KEY, CUSTOM_SYSTEM_ICON);

        Map<String, String> body = new HashMap<String, String>();
        body.put("systemIconUrl", CUSTOM_SYSTEM_ICON + "?v=" + Files.getLastModifiedTime(target).toMillis());
        return ResponseEntity.ok(body);
    }

    /**
     * 恢复默认系统图标
     */
    @DeleteMapping("/ui-icon")
    public ResponseEntity<Map<String, String>> resetSystemIcon() throws IOException {
        Path brandingDir = Paths.get(uploadFilePath, BRANDING_DIR);
        clearExistingCustomIcons(brandingDir);
        saveSetting(SYSTEM_ICON_KEY, DEFAULT_SYSTEM_ICON);

        Map<String, String> body = new HashMap<String, String>();
        body.put("systemIconUrl", DEFAULT_SYSTEM_ICON);
        return ResponseEntity.ok(body);
    }

    private String resolveDefaultSkin() {
        String defaultSkin = "default-light";
        SystemSetting setting = systemSettingService.getSettingByKey(DEFAULT_SKIN_KEY);
        if (setting != null && setting.getSettingValue() != null && !setting.getSettingValue().trim().isEmpty()) {
            defaultSkin = setting.getSettingValue().trim();
        }
        return defaultSkin;
    }

    private String resolveSystemTitle() {
        SystemSetting setting = systemSettingService.getSettingByKey(SYSTEM_TITLE_KEY);
        if (setting != null && setting.getSettingValue() != null && !setting.getSettingValue().trim().isEmpty()) {
            return setting.getSettingValue().trim();
        }
        return DEFAULT_SYSTEM_TITLE;
    }

    private String resolveSystemIconUrl() {
        SystemSetting setting = systemSettingService.getSettingByKey(SYSTEM_ICON_KEY);
        if (setting != null && setting.getSettingValue() != null && !setting.getSettingValue().trim().isEmpty()) {
            String value = setting.getSettingValue().trim();
            if (CUSTOM_SYSTEM_ICON.equals(value)) {
                Path iconPath = resolveCustomIconPath();
                if (iconPath != null && Files.isRegularFile(iconPath)) {
                    try {
                        return CUSTOM_SYSTEM_ICON + "?v=" + Files.getLastModifiedTime(iconPath).toMillis();
                    } catch (IOException e) {
                        return CUSTOM_SYSTEM_ICON;
                    }
                }
                return DEFAULT_SYSTEM_ICON;
            }
            return value;
        }
        return DEFAULT_SYSTEM_ICON;
    }

    private Path resolveCustomIconPath() {
        Path brandingDir = Paths.get(uploadFilePath, BRANDING_DIR);
        if (!Files.isDirectory(brandingDir)) {
            return null;
        }
        String[] extensions = new String[]{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"};
        for (String ext : extensions) {
            Path candidate = brandingDir.resolve(BRANDING_ICON_BASENAME + ext);
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private void clearExistingCustomIcons(Path brandingDir) throws IOException {
        if (!Files.isDirectory(brandingDir)) {
            return;
        }
        String[] extensions = new String[]{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"};
        for (String ext : extensions) {
            Path candidate = brandingDir.resolve(BRANDING_ICON_BASENAME + ext);
            if (Files.isRegularFile(candidate)) {
                Files.delete(candidate);
            }
        }
    }

    private String resolveSafeImageExtension(String originalName, String contentType) {
        String extFromName = null;
        if (StringUtils.hasText(originalName) && originalName.contains(".")) {
            extFromName = originalName.substring(originalName.lastIndexOf('.')).toLowerCase(Locale.ROOT);
        }
        if (".png".equals(extFromName) || "image/png".equals(contentType)) {
            return ".png";
        }
        if (".jpg".equals(extFromName) || ".jpeg".equals(extFromName)
                || "image/jpeg".equals(contentType)) {
            return ".jpg";
        }
        if (".gif".equals(extFromName) || "image/gif".equals(contentType)) {
            return ".gif";
        }
        if (".webp".equals(extFromName) || "image/webp".equals(contentType)) {
            return ".webp";
        }
        if (".svg".equals(extFromName) || "image/svg+xml".equals(contentType)) {
            return ".svg";
        }
        return null;
    }

    private void saveSetting(String key, String value) {
        SystemSetting setting = systemSettingService.getSettingByKey(key);
        if (setting != null) {
            setting.setSettingValue(value);
            systemSettingService.updateSetting(setting.getId(), setting);
        }
    }

    private ResponseEntity<Map<String, Object>> badRequest(ErrorCode errorCode, String message) {
        return ResponseEntity.status(errorCode.getHttpStatus())
                .body(ErrorResponses.toHttpBody(errorCode, message, null));
    }
}
