package com.acme.mall.resource;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.DigestKit;
import com.acme.mall.common.ErrorCode;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import java.io.ByteArrayOutputStream;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 文件上传、下载与分享。
 */
@RestController
public class FileController {

    private final FileStorageService fileStorageService;
    private final FileMapper fileMapper;
    private final FileShareService fileShareService;

    public FileController(FileStorageService fileStorageService,
                          FileMapper fileMapper,
                          FileShareService fileShareService) {
        this.fileStorageService = fileStorageService;
        this.fileMapper = fileMapper;
        this.fileShareService = fileShareService;
    }

    /**
     * 上传附件（反馈与报备材料）。
     */
    @PostMapping("/api/resource/file/upload")
    public ApiResponse<Map<String, Object>> upload(@RequestParam("file") MultipartFile file,
                                                   @RequestParam(value = "scene", defaultValue = "FEEDBACK") String scene) {
        Long uid = CurrentUserHolder.require().getUid();
        try {
            FileObject stored = fileStorageService.save(uid, scene,
                    file.getOriginalFilename(), file.getContentType(), file.getBytes());
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            result.put("fileKey", stored.getFileKey());
            result.put("sizeBytes", stored.getSizeBytes());
            return ApiResponse.ok(result);
        } catch (Exception ex) {
            throw new BizException(ErrorCode.PARAM_INVALID, "文件上传失败");
        }
    }

    /**
     * 头像上传。
     */
    @PostMapping("/api/resource/file/avatar")
    public ApiResponse<Map<String, Object>> avatar(@RequestParam("file") MultipartFile file) {
        Long uid = CurrentUserHolder.require().getUid();
        try {
            FileObject stored = fileStorageService.save(uid, "AVATAR",
                    file.getOriginalFilename(), file.getContentType(), file.getBytes());
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            result.put("fileKey", stored.getFileKey());
            return ApiResponse.ok(result);
        } catch (Exception ex) {
            throw new BizException(ErrorCode.PARAM_INVALID, "头像上传失败");
        }
    }

    /**
     * 文件下载（邮件与站内信中的直达链接）。
     */
    @GetMapping("/api/resource/file/download")
    public ResponseEntity<byte[]> download(@RequestParam("key") String fileKey) throws Exception {
        FileStorageService.FileDownload download = fileStorageService.open(fileKey);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        download.writeTo(buffer);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + download.getFileName() + "\"")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(buffer.toByteArray());
    }

    /**
     * 生成下载凭证：仅文件归属人可获取。
     */
    @GetMapping("/api/resource/file/presign")
    public ApiResponse<String> presign(@RequestParam("key") String fileKey) {
        Long uid = CurrentUserHolder.require().getUid();
        FileObject record = fileMapper.findByKey(fileKey);
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件不存在");
        }
        if (!record.getOwnerUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅文件归属人可获取下载凭证");
        }
        return ApiResponse.ok(DigestKit.sha256Hex(fileKey + "|" + uid));
    }

    /**
     * 创建分享链接：带时效与范围。
     */
    @PostMapping("/api/resource/share/create")
    public ApiResponse<String> createShare(@RequestBody @Valid ShareCreateForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(fileShareService.create(uid, form.getFileKey(), form.getScopeUid(),
                form.getTtlHours() == null ? 24 : form.getTtlHours()));
    }

    /**
     * 打开分享：校验撤销状态、有效期与范围后返回下载地址。
     */
    @GetMapping("/api/resource/share/{ticket}/open")
    public ApiResponse<Map<String, Object>> openShare(@PathVariable("ticket") String ticket) {
        Long uid = CurrentUserHolder.require().getUid();
        String fileKey = fileShareService.fileKeyOf(uid, ticket);
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("fileKey", fileKey);
        result.put("downloadUrl", "/api/resource/file/download?key=" + fileKey);
        return ApiResponse.ok(result);
    }

    /**
     * 撤销分享。
     */
    @PostMapping("/api/resource/share/{ticket}/cancel")
    public ApiResponse<Void> cancelShare(@PathVariable("ticket") String ticket) {
        Long uid = CurrentUserHolder.require().getUid();
        fileShareService.cancel(uid, ticket);
        return ApiResponse.ok();
    }

    /**
     * 分享创建表单。
     */
    public static class ShareCreateForm {

        @NotBlank(message = "文件不能为空")
        private String fileKey;

        /** 指定可打开的会员，空表示不限定 */
        private Long scopeUid;

        private Integer ttlHours;

        public String getFileKey() {
            return fileKey;
        }

        public void setFileKey(String fileKey) {
            this.fileKey = fileKey;
        }

        public Long getScopeUid() {
            return scopeUid;
        }

        public void setScopeUid(Long scopeUid) {
            this.scopeUid = scopeUid;
        }

        public Integer getTtlHours() {
            return ttlHours;
        }

        public void setTtlHours(Integer ttlHours) {
            this.ttlHours = ttlHours;
        }
    }
}
