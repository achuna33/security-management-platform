package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.inspect.PythonSymbolNavigationService;
import com.codeaudit.code_audit_backend.utils.SourceTextDecoder;
import com.codeaudit.code_audit_backend.utils.UploadPathSecurity;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveJars;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.common.artifact.ArtifactStore;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Python「跳转到定义」门面（Inspect SPI：Server 读归档字节 + 转发 Worker symbol-at +
 * 本文件声明 / Neo4j 符号消歧），与 {@link GoNavigationController} 同构、同参数：
 * {@code GET /api/files/python-definition?filename&entryName&offset&projectId}（offset 为 utf-8 字节偏移）。
 * 此前能力矩阵对 Python 已宣告 goToDefinition=true（worker 有 symbol.at），却只有 Java 启发式可用——
 * 对 .py 是假成功（按 Java 类名规则找定义）。Worker 失败不 500，以 found=false + reason 带内返回。
 */
@RestController
@RequestMapping("/api/files")
@RequiredArgsConstructor
public class PythonNavigationController {

    /** 与 Worker 侧 inspect.MAX_SOURCE_BYTES 对齐（512 KiB）。 */
    static final int MAX_PYTHON_SOURCE_BYTES = 512 * 1024;

    private final PythonSymbolNavigationService pythonSymbolNavigationService;
    private final ArtifactStore artifactStore;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    @GetMapping("/python-definition")
    public ResponseEntity<Map<String, Object>> pythonDefinition(
            @RequestParam String filename,
            @RequestParam String entryName,
            @RequestParam int offset,
            @RequestParam Long projectId) {
        if (projectId == null) {
            throw new AppException(ErrorCode.BAD_REQUEST, "projectId 不能为空", null, null);
        }
        try {
            // 安全校验沿用 UploadPathSecurity；解析经 ArtifactStore 物化桥（s3 缓存缺失自动回源）
            UploadPathSecurity.resolveUnderUploadRoot(uploadFilePath, filename);
            Path archivePath = artifactStore.toLocalPath(filename.trim().replace('\\', '/'));
            if (!Files.exists(archivePath)) {
                throw new AppException(ErrorCode.BAD_REQUEST, "归档不存在: " + filename, null, null);
            }
            String sourceText = readEntryText(archivePath, entryName);
            return ResponseEntity.ok(
                    pythonSymbolNavigationService.resolve(projectId, entryName, sourceText, offset));
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    /**
     * 读归档条目源码。条目名优先精确匹配；缺陷页 / 审计页传来的多是 finding 里的相对路径
     * （少了 zip 顶层目录），精确未命中时按尾段匹配且必须唯一——多个条目同名就不猜，报错让调用方给全路径。
     * 解码走 SourceTextDecoder 宽松链：与代码面板展示的正文一致，前端按展示文本算的字节偏移才对得上。
     */
    String readEntryText(Path archivePath, String entryName) throws IOException {
        String wanted = entryName.replace('\\', '/');
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(archivePath);
                ZipFile archive = ArchiveJars.open(handle.getEffectivePath().toFile())) {
            ZipEntry entry = ArchiveEntryUtils.findJarEntry(archive, wanted);
            if (entry == null) {
                entry = uniqueEntryByTail(archive, wanted);
            }
            if (entry == null) {
                throw new AppException(ErrorCode.BAD_REQUEST, "归档内未找到条目: " + entryName, null, null);
            }
            byte[] bytes;
            try (InputStream stream = archive.getInputStream(entry)) {
                bytes = ArchiveEntryUtils.readAllBytes(stream);
            }
            if (bytes.length > MAX_PYTHON_SOURCE_BYTES) {
                throw new AppException(ErrorCode.BAD_REQUEST,
                        "该 .py 文件超过 512 KiB，无法做偏移级符号解析", null, null);
            }
            return SourceTextDecoder.decodeLenient(bytes).text;
        }
    }

    /** 尾段唯一匹配（{@code proj/app/views.py} ← {@code app/views.py}）；无匹配返回 null，多匹配报错。 */
    static ZipEntry uniqueEntryByTail(ZipFile archive, String wanted) {
        String tail = wanted.replace('\\', '/');
        if (tail.startsWith("/")) {
            tail = tail.substring(1);
        }
        if (tail.isEmpty() || tail.indexOf('/') < 0) {
            return null; // 裸文件名（app.py）跨目录撞名概率高，不做尾段匹配
        }
        List<ZipEntry> matches = new ArrayList<ZipEntry>();
        java.util.Enumeration<? extends ZipEntry> entries = archive.entries();
        while (entries.hasMoreElements()) {
            ZipEntry candidate = entries.nextElement();
            if (!candidate.isDirectory() && candidate.getName().endsWith("/" + tail)) {
                matches.add(candidate);
            }
        }
        if (matches.size() == 1) {
            return matches.get(0);
        }
        if (matches.size() > 1) {
            StringBuilder names = new StringBuilder();
            for (ZipEntry match : matches) {
                if (names.length() > 0) {
                    names.append("、");
                }
                names.append(match.getName());
            }
            throw new IllegalArgumentException("归档内多个条目匹配 " + wanted + "：" + names
                    + "；请用完整条目路径");
        }
        return null;
    }
}
