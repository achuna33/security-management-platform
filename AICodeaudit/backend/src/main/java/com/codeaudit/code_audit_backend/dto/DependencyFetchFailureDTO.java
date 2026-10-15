package com.codeaudit.code_audit_backend.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 依赖拉取失败明细（尽力拉取语义下单个依赖的失败记录）：
 * 落库 project_configs.dep_fetch_failures（JSON 数组），配置页以气泡展示。
 */
@Data
@AllArgsConstructor
@NoArgsConstructor
public class DependencyFetchFailureDTO {

    /** maven / npm / go / composer */
    private String ecosystem;

    /** Maven 为 groupId:artifactId；其余为包名/模块名 */
    private String name;

    private String version;

    /** 一行失败摘要（已脱敏截断），如 "was not found in aliyun/jeecg 私服" */
    private String error;
}
