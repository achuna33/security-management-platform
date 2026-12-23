package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 平台上传上限的 Content-Length 预检：超限在读请求体之前就回 413 统一失败体、不进过滤链；
 * multipart 开销有余量；长度未知与非上传路径放行。
 */
class UploadSizeLimitFilterTest {

    private static final long MB = 1024L * 1024L;
    private static final long LIMIT_BYTES = 2048L * MB;

    private UploadLimitResolver uploadLimitResolver;
    private UploadSizeLimitFilter filter;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        uploadLimitResolver = mock(UploadLimitResolver.class);
        when(uploadLimitResolver.maxBytes()).thenReturn(LIMIT_BYTES);
        when(uploadLimitResolver.limitExceeded(anyLong())).thenAnswer(invocation -> {
            long actual = invocation.getArgument(0);
            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("limitMb", 2048);
            details.put("actualBytes", actual);
            return new AppException(ErrorCode.PAYLOAD_TOO_LARGE,
                    "代码包 " + actual + " 字节超过平台上限 2048MB", details);
        });
        filter = new UploadSizeLimitFilter(uploadLimitResolver);
        response = new MockHttpServletResponse();
    }

    @Test
    void rejectsOversizeUploadBeforeReadingBody() throws Exception {
        MockHttpServletRequest request = uploadRequest("/api/files/upload", LIMIT_BYTES + 2 * MB);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(413, response.getStatus());
        assertNull(chain.getRequest(), "超限请求不应继续进入过滤链");
        assertTrue(response.getContentType().startsWith("application/json"));
        assertTrue(response.getContentAsString().contains("\"errorCode\":\"PAYLOAD_TOO_LARGE\""));
        assertTrue(response.getContentAsString().contains("超过平台上限"));
    }

    @Test
    void appliesToEveryCodePackageUploadEndpoint() throws Exception {
        for (String path : UploadSizeLimitFilter.UPLOAD_PATHS) {
            response = new MockHttpServletResponse();
            filter.doFilter(uploadRequest(path, LIMIT_BYTES + 2 * MB), response, new MockFilterChain());
            assertEquals(413, response.getStatus(), "should reject on " + path);
        }
        // 尾斜杠与 Spring MVC 的匹配口径一致
        response = new MockHttpServletResponse();
        filter.doFilter(uploadRequest("/api/files/upload/", LIMIT_BYTES + 2 * MB), response, new MockFilterChain());
        assertEquals(413, response.getStatus());
    }

    @Test
    void passesWithinLimitIncludingMultipartOverhead() throws Exception {
        // 请求体 = 文件 + multipart 边界/分片头：恰好等于上限的文件，其请求体会略大于上限，不能误拒
        MockHttpServletRequest request = uploadRequest("/api/files/upload", LIMIT_BYTES + 512);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(200, response.getStatus());
        assertNotNull(chain.getRequest(), "未超限应放行");
        verify(uploadLimitResolver, never()).limitExceeded(anyLong());
    }

    @Test
    void passesWhenContentLengthUnknown() throws Exception {
        // chunked 传输：没有 Content-Length，交给入库服务按实际字节数把关
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/files/upload");
        request.setServletPath("/api/files/upload");
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNotNull(chain.getRequest());
        verify(uploadLimitResolver, never()).limitExceeded(anyLong());
    }

    @Test
    void passesWhenContentLengthHeaderIsMalformed() throws Exception {
        // 长度头格式异常按未知处理，交给入库服务按实际字节数把关；不能因为一个坏头把请求挡在门外
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/files/upload") {
            @Override
            public long getContentLengthLong() {
                throw new NumberFormatException("not-a-number");
            }
        };
        request.setServletPath("/api/files/upload");
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertNotNull(chain.getRequest());
        verify(uploadLimitResolver, never()).limitExceeded(anyLong());
    }

    @Test
    void skipsNonUploadPathsAndNonPost() throws Exception {
        for (MockHttpServletRequest request : new MockHttpServletRequest[]{
                uploadRequest("/api/auth/login", LIMIT_BYTES * 2),
                uploadRequest("/api/system/ui-icon", LIMIT_BYTES * 2),
                new MockHttpServletRequest("GET", "/api/files/upload")}) {
            request.setServletPath(request.getRequestURI());
            response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(request, response, chain);

            assertEquals(200, response.getStatus());
            assertNotNull(chain.getRequest(), "非上传路径 / 非 POST 不应拦截: " + request.getRequestURI());
            assertFalse(response.getContentAsString().contains("PAYLOAD_TOO_LARGE"));
        }
    }

    private static MockHttpServletRequest uploadRequest(String path, long contentLength) {
        // Spring Test 5.3 的 MockHttpServletRequest.getContentLengthLong() 只认 setContent() 的字节数、不读
        // Content-Length 头；这里不能真分配上 GB 的字节数，所以直接覆写长度（头照设，贴近真实请求）
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path) {
            @Override
            public long getContentLengthLong() {
                return contentLength;
            }
        };
        request.setServletPath(path);
        request.addHeader("Content-Type", "multipart/form-data; boundary=probe");
        request.addHeader("Content-Length", String.valueOf(contentLength));
        return request;
    }
}
