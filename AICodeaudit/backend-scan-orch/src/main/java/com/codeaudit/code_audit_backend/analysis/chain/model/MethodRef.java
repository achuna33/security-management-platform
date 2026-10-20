package com.codeaudit.code_audit_backend.analysis.chain.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 方法引用：一个引擎全族的方法身份载体。
 * <p>
 * file 缺失时（如 SAST 链快照仅携带 JVM logicalId），method 字段直接存放 logicalId，
 * 归一化时原样直通（见 {@code ChainNormalizer#canonicalMethodKey} 的引擎 codec 约定）。
 * line 只进证据不进身份：行号随版本漂移，不参与 chainId。
 * <p>
 * TODO-153/PR-A：{@code identityKey} 是引擎原生稳定身份键（worker v2 logicalId、JVM logicalId 等），
 * 非空时优先于 file#method 参与身份计算（见 {@code ChainNormalizer#canonicalMethodKey}）；
 * 只进身份不进展示。C# FILE_METHOD(_PARAMS) 形态不携带（身份走 file#method，S3 身份桥负责对齐）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class MethodRef {

    /** 仓库相对路径（归一化时统一分隔符与大小写）；可为 null（logicalId 直通形态）。 */
    private String file;

    /** 方法名或引擎 logicalId（如 com.foo.Bar.baz()V）。 */
    private String method;

    /** 参数类型列表；null 表示未知参数形态（与空列表「零参」区分）。 */
    private java.util.List<String> paramTypes;

    /** 行号（0 或 null 表示未知），仅作证据定位。 */
    private Integer line;

    /** 引擎原生稳定身份键；非空时优先于 file#method 参与身份，null 走既有逻辑。 */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String identityKey;
}
