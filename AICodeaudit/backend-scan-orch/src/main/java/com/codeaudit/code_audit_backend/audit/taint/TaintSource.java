package com.codeaudit.code_audit_backend.audit.taint;

import lombok.Builder;
import lombok.Data;

/**
 * 污点来源
 * 表示不可信数据的来源
 */
@Data
@Builder
public class TaintSource {
    /**
     * 来源类型
     */
    private SourceType type;

    /**
     * 来源名称
     */
    private String name;

    /**
     * 来源描述
     */
    private String description;

    /**
     * 代码位置
     */
    private CodeLocation location;

    /**
     * 污点来源类型枚举
     */
    public enum SourceType {
        /**
         * HTTP请求参数
         */
        HTTP_PARAMETER,
        /**
         * HTTP请求体
         */
        HTTP_BODY,
        /**
         * HTTP请求头
         */
        HTTP_HEADER,
        /**
         * Cookie
         */
        COOKIE,
        /**
         * URL 路径变量（@PathVariable 绑定）
         */
        PATH_VARIABLE,
        /**
         * 文件上传（multipart；TODO-138：同为攻击者可控 Web 输入面）
         */
        FILE_UPLOAD,
        /**
         * 请求元信息（getQueryString 等原始请求行/元数据读取）
         */
        SERVER_META,
        /**
         * 环境变量
         */
        ENVIRONMENT_VARIABLE,
        /**
         * 配置文件
         */
        CONFIG_FILE,
        /**
         * 数据库输入
         */
        DATABASE_INPUT,
        /**
         * 外部API输入
         */
        EXTERNAL_API_INPUT,
        /**
         * 文件输入
         */
        FILE_INPUT,
        /**
         * 压缩包条目（ZipEntry/JarEntry.getName、getNextEntry 读出的条目名；
         * Zip Slip 类规则的特定污点源——接收者类型门控，见 WebFrameworkTaintSourceCollector）
         */
        ZIP_ENTRY,
        /**
         * 其他来源
         */
        OTHER
    }
}
