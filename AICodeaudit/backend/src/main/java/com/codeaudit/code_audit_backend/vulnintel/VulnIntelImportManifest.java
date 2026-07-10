package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 批量离线导入任务清单（JSON 持久化到临时 manifest 文件）。
 */
@Data
public class VulnIntelImportManifest {

    private boolean replaceExisting;
    private List<Item> items = new ArrayList<Item>();

    @Data
    public static class Item {
        private String ecosystem;
        private String filePath;
    }
}
