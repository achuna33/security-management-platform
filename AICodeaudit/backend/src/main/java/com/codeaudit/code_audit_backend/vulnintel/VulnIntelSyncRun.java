package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Table;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "vuln_intel_sync_runs")
public class VulnIntelSyncRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 32)
    private String ecosystem;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    @Column(name = "finished_at")
    private LocalDateTime finishedAt;

    @Column(name = "files_processed")
    private Integer filesProcessed = 0;

    @Column(name = "entries_upserted")
    private Integer entriesUpserted = 0;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    /** sync=在线同步, import=离线上传, nvd_enrich=NVD 元数据 enrichment */
    @Column(name = "operation", length = 32)
    private String operation = "sync";

    /** 当前正在处理的生态（Maven/npm） */
    @Column(name = "current_ecosystem", length = 32)
    private String currentEcosystem;

    /** downloading / importing */
    @Column(name = "sync_stage", length = 32)
    private String syncStage;

    /** 当前生态已处理的 advisory 数（多生态同步时与 filesProcessed 累计值区分） */
    @Column(name = "current_ecosystem_files_processed")
    private Integer currentEcosystemFilesProcessed = 0;

    /** manual / scheduled */
    @Column(name = "trigger_source", length = 32)
    private String triggerSource = "manual";

    /** 是否强制全量下载（import 时表示 replaceExisting） */
    @Column(name = "force_full_download")
    private Boolean forceFullDownload = false;

    /** Worker 子进程 PID */
    @Column(name = "worker_pid")
    private Long workerPid;

    /** 离线导入临时文件路径（Worker 读取后删除） */
    @Column(name = "import_file_path", length = 512)
    private String importFilePath;
}
