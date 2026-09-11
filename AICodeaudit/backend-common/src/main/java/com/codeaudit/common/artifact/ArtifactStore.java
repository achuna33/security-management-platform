package com.codeaudit.common.artifact;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Path;

/**
 * 制品/文件存储抽象（微服务改造 M0 引入，M1 落地 S3/MinIO 切换）。
 *
 * <p>目标是把对共享卷 {@code uploads_data} 的隐式依赖收敛到该接口后面：
 * local 实现包住 uploads 目录布局；S3/MinIO 实现（M1，{@code artifact-store.backend=s3}）
 * 以对象存储为持久真身、本地目录为物化缓存，读路径零变化。
 * 键名迁往 {@code artifacts/{tenant}/{project}/{sha256}/...} 结构涉及 file_uuid
 * 数据模型迁移，推迟到 M2。
 *
 * <p>key 语义：相对存储根的相对键（当前为平铺文件名，如 {@code 3f2a....jar}）。
 * uri 形如 {@code local:<key>}；S3 实现为 {@code s3:<bucket>/<key>}。
 */
public interface ArtifactStore {

    String SCHEME_LOCAL = "local";
    String SCHEME_S3 = "s3";

    /** 本实现的 scheme 标识（local / s3）。 */
    String scheme();

    /** 打开写入流；父目录不存在时创建。写入方自行关闭流。 */
    OutputStream openOutputStream(String key) throws IOException;

    /** 打开读取流；不存在时抛 IOException。 */
    InputStream openInputStream(String key) throws IOException;

    boolean exists(String key);

    void delete(String key) throws IOException;

    /** key → uri（{@code scheme:key}）。 */
    String toUri(String key);

    /**
     * 从 uri 还原 key；scheme 不匹配或格式非法抛 IllegalArgumentException。
     */
    String toKey(String uri);

    /**
     * 本地路径桥（过渡期沿用 Files.* 的既有读路径使用）。
     * local 实现直接返回存储路径；S3/MinIO 实现（M1）把本地目录视作物化缓存——
     * 缓存缺失时自动从对象存储下载物化，远端亦缺失时返回目标路径由调用方判存在。
     */
    Path toLocalPath(String key);
}
