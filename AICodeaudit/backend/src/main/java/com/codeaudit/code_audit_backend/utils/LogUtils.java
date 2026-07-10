package com.codeaudit.code_audit_backend.utils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;

/**
 * 日志工具类，提供一致的日志记录接口
 */
public class LogUtils {

    /** 写入 audit.log 的 Logger（对应 logback audit 分包） */
    public static final Logger AUDIT_LOGGER = LoggerFactory.getLogger("com.codeaudit.code_audit_backend.audit");

    /**
     * 获取Logger实例
     * @param clazz 类对象
     * @return Logger实例
     */
    public static Logger getLogger(Class<?> clazz) {
        return LoggerFactory.getLogger(clazz);
    }

    /**
     * 获取Logger实例
     * @param name 名称
     * @return Logger实例
     */
    public static Logger getLogger(String name) {
        return LoggerFactory.getLogger(name);
    }

    /**
     * 记录审计操作日志
     * @param logger Logger实例
     * @param operation 操作名称
     * @param username 用户名
     * @param details 操作详情
     */
    public static void logAudit(Logger logger, String operation, String username, String details) {
        logger.info("[AUDIT] User: {} | Operation: {} | Details: {}", 
                StringUtils.hasText(username) ? username : "anonymous", 
                operation, 
                StringUtils.hasText(details) ? details : "none");
    }

    /**
     * 记录审计操作（写入 audit.log）。
     */
    public static void logAudit(String operation, String details) {
        logAudit(AUDIT_LOGGER, operation, resolveUsername(), details);
    }

    /**
     * 从 SecurityContext 解析当前用户名。
     */
    public static String resolveUsername() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            return "anonymous";
        }
        String name = authentication.getName();
        if (!StringUtils.hasText(name) || "anonymousUser".equals(name)) {
            return "anonymous";
        }
        return name;
    }

    /**
     * 记录API访问日志
     * @param logger Logger实例
     * @param method HTTP方法
     * @param path 请求路径
     * @param ip IP地址
     * @param username 用户名
     * @param statusCode 状态码
     * @param responseTime 响应时间（毫秒）
     */
    public static void logApiAccess(Logger logger, String method, String path, String ip, String username, int statusCode, long responseTime) {
        logger.info("[API_ACCESS] IP: {} | User: {} | Method: {} | Path: {} | Status: {} | Time: {}ms", 
                ip, 
                StringUtils.hasText(username) ? username : "anonymous", 
                method, 
                path, 
                statusCode, 
                responseTime);
    }

    /**
     * 记录文件上传日志
     * @param logger Logger实例
     * @param username 用户名
     * @param fileName 文件名
     * @param fileSize 文件大小
     * @param projectId 项目ID
     * @param taskId 任务ID
     */
    public static void logFileUpload(Logger logger, String username, String fileName, long fileSize, Long projectId, Long taskId) {
        logger.info("[FILE_UPLOAD] User: {} | File: {} | Size: {} bytes | Project: {} | Task: {}", 
                StringUtils.hasText(username) ? username : "anonymous", 
                fileName, 
                fileSize, 
                projectId, 
                taskId);
    }

    /**
     * 记录异常日志
     * @param logger Logger实例
     * @param message 错误消息
     * @param ex 异常对象
     */
    public static void logError(Logger logger, String message, Exception ex) {
        logger.error(message, ex);
    }

    /**
     * 记录调试信息
     * @param logger Logger实例
     * @param message 调试消息
     * @param params 参数
     */
    public static void logDebug(Logger logger, String message, Object... params) {
        logger.debug(message, params);
    }

    /**
     * 记录信息日志
     * @param logger Logger实例
     * @param message 信息消息
     * @param params 参数
     */
    public static void logInfo(Logger logger, String message, Object... params) {
        logger.info(message, params);
    }

    /**
     * 记录警告日志
     * @param logger Logger实例
     * @param message 警告消息
     * @param params 参数
     */
    public static void logWarn(Logger logger, String message, Object... params) {
        logger.warn(message, params);
    }
}
