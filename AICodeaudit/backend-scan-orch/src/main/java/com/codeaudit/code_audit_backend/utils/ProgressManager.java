package com.codeaudit.code_audit_backend.utils;

import java.util.HashMap;
import java.util.Map;

/**
 * 进度管理服务（legacy）。
 * <p>
 * 扫描流水线进度已写入 {@code audit_tasks}；本类仅用于已废弃的
 * {@code GET /api/neo4j/save-method-call-graph} 单独重建关系图场景。
 * </p>
 *
 * @deprecated 扫描任务请使用 {@code POST /api/scan-tasks} 与 {@code GET /api/audit-tasks/{id}/progress}
 */
@Deprecated
public class ProgressManager {

    /**
     * 存储进度信息的Map，键为项目ID，值为进度对象
     */
    private static final Map<Long, ProgressInfo> progressMap = new HashMap<>();

    /**
     * 进度信息类
     */
    public static class ProgressInfo {
        private double progress; // 进度百分比
        private int totalFiles; // 总文件数
        private int processedFiles; // 已处理文件数
        private String currentFile; // 当前处理的文件
        private boolean completed; // 是否完成
        private String status; // running/completed/failed
        private String message; // 阶段或错误信息

        public double getProgress() {
            return progress;
        }

        public void setProgress(double progress) {
            this.progress = progress;
        }

        public int getTotalFiles() {
            return totalFiles;
        }

        public void setTotalFiles(int totalFiles) {
            this.totalFiles = totalFiles;
        }

        public int getProcessedFiles() {
            return processedFiles;
        }

        public void setProcessedFiles(int processedFiles) {
            this.processedFiles = processedFiles;
        }

        public String getCurrentFile() {
            return currentFile;
        }

        public void setCurrentFile(String currentFile) {
            this.currentFile = currentFile;
        }

        public boolean isCompleted() {
            return completed;
        }

        public void setCompleted(boolean completed) {
            this.completed = completed;
        }

        public String getStatus() {
            return status;
        }

        public void setStatus(String status) {
            this.status = status;
        }

        public String getMessage() {
            return message;
        }

        public void setMessage(String message) {
            this.message = message;
        }
    }

    /**
     * 初始化进度信息
     * @param projectId 项目ID
     * @param totalFiles 总文件数
     */
    public static void initProgress(Long projectId, int totalFiles) {
        ProgressInfo info = new ProgressInfo();
        info.setProgress(0);
        info.setTotalFiles(totalFiles);
        info.setProcessedFiles(0);
        info.setCurrentFile("开始解析...");
        info.setCompleted(false);
        info.setStatus("running");
        info.setMessage("开始解析...");
        progressMap.put(projectId, info);
    }

    /**
     * 更新进度信息
     * @param projectId 项目ID
     * @param processedFiles 已处理文件数
     * @param currentFile 当前处理的文件
     */
    public static void updateProgress(Long projectId, int processedFiles, String currentFile) {
        ProgressInfo info = progressMap.get(projectId);
        if (info != null) {
            info.setProcessedFiles(processedFiles);
            info.setCurrentFile(currentFile);
            info.setMessage(currentFile);
            info.setStatus("running");
            if (info.getTotalFiles() > 0) {
                double progress = (double) processedFiles / info.getTotalFiles() * 100;
                info.setProgress(Math.min(progress, 100));
            }
        }
    }

    /**
     * 按百分比更新进度（适合非文件型任务）。
     */
    public static void updateProgressPercent(Long projectId, double progress, String message) {
        ProgressInfo info = progressMap.get(projectId);
        if (info != null) {
            info.setProgress(Math.max(0, Math.min(progress, 100)));
            info.setCurrentFile(message);
            info.setMessage(message);
            info.setStatus("running");
            int total = info.getTotalFiles() > 0 ? info.getTotalFiles() : 100;
            info.setTotalFiles(total);
            info.setProcessedFiles((int) Math.round(info.getProgress() / 100.0 * total));
        }
    }

    /**
     * 完成进度
     * @param projectId 项目ID
     */
    public static void completeProgress(Long projectId) {
        ProgressInfo info = progressMap.get(projectId);
        if (info != null) {
            info.setProgress(100);
            info.setCompleted(true);
            info.setStatus("completed");
            info.setMessage("已完成");
        }
    }

    /**
     * 标记失败。
     */
    public static void failProgress(Long projectId, String message) {
        ProgressInfo info = progressMap.get(projectId);
        if (info != null) {
            info.setCompleted(true);
            info.setStatus("failed");
            info.setMessage(message);
            info.setCurrentFile(message);
        }
    }

    /**
     * 获取进度信息
     * @param projectId 项目ID
     * @return 进度信息
     */
    public static ProgressInfo getProgress(Long projectId) {
        return progressMap.get(projectId);
    }

    /**
     * 清除进度信息
     * @param projectId 项目ID
     */
    public static void clearProgress(Long projectId) {
        progressMap.remove(projectId);
    }
}
