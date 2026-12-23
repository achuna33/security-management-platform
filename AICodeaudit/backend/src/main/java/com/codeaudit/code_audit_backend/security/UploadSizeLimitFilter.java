package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.code_audit_backend.utils.MdcUtils;
import com.codeaudit.common.error.AppException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.security.SecurityProperties;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * 代码包上传的平台大小预检：按 Content-Length 在读请求体之前拒掉超限请求（平台设置「上传限制」）。
 *
 * <p>必须排在安全链之前：{@link JwtAuthenticationFilter} 取参数时 Tomcat 即解析 multipart，请求体会先被
 * 整个写进临时目录，等控制器再拒就晚了。顺序取 {@code SecurityProperties.DEFAULT_FILTER_ORDER - 10}：
 * 在 TraceId / Cors（HIGHEST_PRECEDENCE，保证错误体带 requestId、跨域响应带 CORS 头）之后、安全链之前。
 * 只看请求头，不碰 getParameter / getParts。
 *
 * <p>Content-Length 含 multipart 边界与分片头的开销（几百字节），所以留 1MB 余量避免临界误拒；
 * 精确到文件字节数的判定在入库服务（ArtifactIngestService / ScanArtifactIngestService）。
 * chunked 传输拿不到 Content-Length 的，直接放行给入库服务按实际字节数把关。
 */
@Component
@Order(SecurityProperties.DEFAULT_FILTER_ORDER - 10)
public class UploadSizeLimitFilter extends OncePerRequestFilter {

    /** 走代码包入库的三个入口（本地上传、审计任务上传、CI 接入）。 */
    static final Set<String> UPLOAD_PATHS = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "/api/files/upload",
            "/api/audit-tasks/upload",
            "/api/scan-tasks/ingest")));

    /** multipart 边界与分片头的余量。 */
    static final long MULTIPART_OVERHEAD_SLACK_BYTES = 1024L * 1024L;

    private static final Logger log = LoggerFactory.getLogger(UploadSizeLimitFilter.class);

    private final UploadLimitResolver uploadLimitResolver;

    public UploadSizeLimitFilter(UploadLimitResolver uploadLimitResolver) {
        this.uploadLimitResolver = uploadLimitResolver;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        String path = LicenseEnforcementFilter.resolveApiPath(request);
        // Spring MVC 默认也匹配尾斜杠（/api/files/upload/），按同一口径识别
        if (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return !UPLOAD_PATHS.contains(path);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        long contentLength = contentLengthOrUnknown(request);
        if (contentLength < 0) {
            filterChain.doFilter(request, response);
            return;
        }
        if (contentLength > uploadLimitResolver.maxBytes() + MULTIPART_OVERHEAD_SLACK_BYTES) {
            AppException exceeded = uploadLimitResolver.limitExceeded(contentLength);
            log.warn("Upload rejected by platform limit: path={} contentLength={} requestId={}",
                    LicenseEnforcementFilter.resolveApiPath(request), contentLength, MdcUtils.getRequestId());
            FilterErrorWriter.write(response, exceeded.getErrorCode(), exceeded.getMessage(), exceeded.getDetails());
            return;
        }
        filterChain.doFilter(request, response);
    }

    /** Content-Length；缺省或格式异常一律按未知（-1）处理，交给入库服务把关。 */
    private static long contentLengthOrUnknown(HttpServletRequest request) {
        try {
            return request.getContentLengthLong();
        } catch (NumberFormatException e) {
            return -1L;
        }
    }
}
