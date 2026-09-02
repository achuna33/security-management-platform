package com.audit.controller;

import com.audit.model.HostAsset;
import com.audit.model.User;
import com.audit.service.HostAssetService;
import com.audit.util.ActionPermissions;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/host-assets")
public class HostAssetController {
    private static final Logger logger = LoggerFactory.getLogger(HostAssetController.class);

    private final HostAssetService hostAssetService;

    public HostAssetController(HostAssetService hostAssetService) {
        this.hostAssetService = hostAssetService;
    }

    @GetMapping
    @PreAuthorize("hasRole('SUPER_ADMIN') or hasAuthority('PERMISSION_HOST-ASSETS-LIST')")
    public ResponseEntity<List<HostAsset>> getAll() {
        return ResponseEntity.ok(hostAssetService.getAllHostAssets());
    }

    @GetMapping("/import/template")
    @PreAuthorize(ActionPermissions.CAN_DOWNLOAD_HOST_ASSET_IMPORT_TEMPLATE)
    public ResponseEntity<byte[]> downloadImportTemplate() {
        try {
            byte[] xlsx = hostAssetService.buildImportTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("host_asset_import_template.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Failed to build host asset import template: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @GetMapping("/import/template/container")
    @PreAuthorize(ActionPermissions.CAN_DOWNLOAD_HOST_ASSET_IMPORT_TEMPLATE)
    public ResponseEntity<byte[]> downloadContainerImportTemplate() {
        try {
            byte[] xlsx = hostAssetService.buildContainerImportTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("容器资产导入模板.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("Failed to build container host import template: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @PostMapping("/import")
    @PreAuthorize(ActionPermissions.CAN_IMPORT_HOST_ASSETS)
    public ResponseEntity<String> importAssets(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "mode", required = false, defaultValue = "create") String mode) {
        try {
            User user = SecurityUtils.getCurrentUser();
            HostAssetService.HostAssetImportResult result = hostAssetService.importAssets(
                    file, user, HostAssetService.HostAssetImportMode.from(mode));
            return ResponseEntity.ok(result.toMessage());
        } catch (Exception e) {
            logger.error("Failed to import host assets: {}", e.getMessage(), e);
            return new ResponseEntity<>("Failed to import host assets: " + e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }
}
