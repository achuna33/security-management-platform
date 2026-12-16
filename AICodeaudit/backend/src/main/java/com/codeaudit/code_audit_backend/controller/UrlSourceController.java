package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.codeaudit.code_audit_backend.repository.CredentialRepository;
import com.codeaudit.code_audit_backend.service.ArtifactIngestService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.utils.UrlArtifactDownloader;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * URL 直链源码包导入：服务端下载制品直链（内网 Nexus/Artifactory 等），
 * 经与本地地上传完全相同的入库链路（白名单/魔数/归一化/FileInfo），
 * 导入结果按「本地上传」口径绑定 fileUuid——不新增持久化状态，重新导入即重新点击。
 */
@RestController
@RequestMapping("/api/url-source")
@RequiredArgsConstructor
@Slf4j
public class UrlSourceController {

    private final UrlArtifactDownloader urlArtifactDownloader;
    private final ArtifactIngestService artifactIngestService;
    private final CredentialRepository credentialRepository;

    @Data
    public static class UrlPullRequest {
        private String url;
        private Long credentialId;
        private Long projectId;
    }

    @PostMapping("/pull")
    public ResponseEntity<?> pullFromUrl(@RequestBody UrlPullRequest request) {
        if (request == null || !StringUtils.hasText(request.getUrl())) {
            return badRequest("URL不能为空");
        }
        String rawUrl = request.getUrl().trim();
        if (ArchiveTypeUtil.extractArchiveSuffix(rawUrl) == null
                && !looksLikeDirectArtifactUrl(rawUrl)) {
            return badRequest("URL 无法识别源码包格式（需以 .zip/.tar.gz/.7z 等白名单后缀结尾，"
                    + "或由服务器返回带文件名的 Content-Disposition）；支持 "
                    + ArchiveTypeUtil.whitelistedSuffixesForMessage());
        }

        UrlArtifactDownloader.AuthSpec auth = UrlArtifactDownloader.AuthSpec.none();
        if (request.getCredentialId() != null) {
            Credential credential = credentialRepository.findById(request.getCredentialId())
                    .orElseThrow(() -> new AppException(ErrorCode.BAD_REQUEST, "凭证不存在", null));
            auth = toAuthSpec(credential);
        }

        UrlArtifactDownloader.DownloadedArtifact downloaded = null;
        try {
            downloaded = urlArtifactDownloader.download(rawUrl, auth);
            String filename = downloaded.getFilename();
            if (ArchiveTypeUtil.extractArchiveSuffix(filename) == null) {
                return badRequest("下载内容的文件名不在格式白名单内（" + (StringUtils.hasText(filename) ? filename : "未识别")
                        + "）；支持 " + ArchiveTypeUtil.whitelistedSuffixesForMessage());
            }
            log.info("URL 源码包下载完成: url={} file={} credentialId={}",
                    rawUrl, filename, request.getCredentialId());

            ArtifactIngestService.IngestResult ingested = artifactIngestService.ingest(
                    Files.newInputStream(downloaded.getTempFile()), filename,
                    request.getProjectId(), null, -1L);

            Map<String, Object> response = new HashMap<>();
            response.put("filename", ingested.getFilename());
            response.put("originalFilename", ingested.getOriginalFilename());
            response.put("filePath", ingested.getFilePath().toString());
            response.put("size", ingested.getSize());
            response.put("contentSha256", ingested.getContentSha256());
            response.put("fileUuid", ingested.getFileUuid());
            response.put("projectId", request.getProjectId());
            LogUtils.logAudit("URL_SOURCE_PULL", "url=" + rawUrl + " uuid=" + ingested.getFileUuid()
                    + " projectId=" + request.getProjectId() + " size=" + ingested.getSize());
            return ResponseEntity.ok(response);
        } catch (ArtifactIngestService.IntegrityMismatchException
                | ArtifactIngestService.FormatMismatchException
                | ArtifactIngestService.NormalizeFailedException e) {
            return badRequest(e.getMessage());
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        } catch (IOException e) {
            log.warn("URL 源码包导入失败: url={} : {}", rawUrl, e.getMessage());
            return badRequest("URL 源码包导入失败：" + e.getMessage());
        } catch (AppException e) {
            throw e;
        } catch (Exception e) {
            log.error("URL 源码包导入异常: url={}", rawUrl, e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, e.getMessage(), null));
        } finally {
            if (downloaded != null) {
                try {
                    Files.deleteIfExists(Paths.get(downloaded.getTempFile().toUri()));
                } catch (IOException ignored) {
                }
            }
        }
    }

    /**
     * URL 本身无白名单后缀时，若带常见查询串（Nexus/Artifactory 直链常为 /artifact?download），
     * 交给下载后的 Content-Disposition 文件名判定；否则直接拒绝。
     */
    /** 凭证记录 → HTTP 鉴权材料（工具层不接触实体，换算收口在控制器层）。 */
    private static UrlArtifactDownloader.AuthSpec toAuthSpec(Credential credential) {
        String kind = credential.getKind() == null ? "" : credential.getKind().trim().toUpperCase(java.util.Locale.ROOT);
        if ("PASSWORD".equals(kind)) {
            return UrlArtifactDownloader.AuthSpec.basic(credential.getUsername(), credential.getPassword());
        }
        if ("KEY".equals(kind)) {
            return UrlArtifactDownloader.AuthSpec.bearer(credential.getAccessKey());
        }
        throw new AppException(ErrorCode.BAD_REQUEST, "不支持的凭证类型: " + kind, null);
    }

    private static boolean looksLikeDirectArtifactUrl(String url) {
        return url.indexOf('?') >= 0 || url.indexOf('#') >= 0;
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        return ResponseEntity.badRequest()
                .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null));
    }
}
