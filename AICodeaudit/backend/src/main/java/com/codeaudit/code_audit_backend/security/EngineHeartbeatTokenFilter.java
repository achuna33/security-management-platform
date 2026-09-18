package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.engine.EngineHeartbeatPaths;
import com.codeaudit.code_audit_backend.engine.EngineRegistryProperties;
import com.codeaudit.common.error.ErrorCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ReadListener;
import javax.servlet.ServletException;
import javax.servlet.ServletInputStream;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Token gate, 4KB cap, and disabled-registry 503 for POST /internal/engine-heartbeat.
 * Empty configured token never admits traffic.
 */
@Component
public class EngineHeartbeatTokenFilter extends OncePerRequestFilter {

    private final EngineRegistryProperties properties;

    public EngineHeartbeatTokenFilter(EngineRegistryProperties properties) {
        this.properties = properties;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !EngineHeartbeatPaths.isIngest(request.getMethod(),
                LicenseEnforcementFilter.resolveApiPath(request));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (!properties.isEnabled()) {
            FilterErrorWriter.write(response, ErrorCode.SERVICE_UNAVAILABLE, "engine registry disabled");
            return;
        }
        String configured = properties.getHeartbeatToken();
        String provided = request.getHeader(EngineHeartbeatPaths.TOKEN_HEADER);
        if (!StringUtils.hasText(configured) || !constantTimeEquals(configured, provided)) {
            FilterErrorWriter.write(response, ErrorCode.UNAUTHORIZED, "invalid heartbeat token");
            return;
        }
        int max = Math.max(1, properties.getMaxBodyBytes());
        int contentLength = request.getContentLength();
        if (contentLength > max) {
            FilterErrorWriter.write(response, ErrorCode.BAD_REQUEST, "heartbeat body exceeds 4KB");
            return;
        }
        CachedBodyRequest cached;
        try {
            cached = CachedBodyRequest.from(request, max);
        } catch (BodyTooLargeException e) {
            FilterErrorWriter.write(response, ErrorCode.BAD_REQUEST, "heartbeat body exceeds 4KB");
            return;
        }
        filterChain.doFilter(cached, response);
    }

    static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        byte[] left = expected.getBytes(StandardCharsets.UTF_8);
        byte[] right = actual.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(left, right);
    }

    static final class BodyTooLargeException extends IOException {
        BodyTooLargeException() {
            super("body too large");
        }
    }

    static final class CachedBodyRequest extends HttpServletRequestWrapper {
        private final byte[] body;

        private CachedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        static CachedBodyRequest from(HttpServletRequest request, int maxBytes) throws IOException {
            InputStream in = request.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[512];
            int total = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                total += n;
                if (total > maxBytes) {
                    throw new BodyTooLargeException();
                }
                out.write(buf, 0, n);
            }
            return new CachedBodyRequest(request, out.toByteArray());
        }

        @Override
        public ServletInputStream getInputStream() {
            final ByteArrayInputStream source = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public int read() {
                    return source.read();
                }

                @Override
                public boolean isFinished() {
                    return source.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener readListener) {
                    // not used
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }

        @Override
        public String getContentType() {
            String type = super.getContentType();
            return type != null ? type : MediaType.APPLICATION_JSON_VALUE;
        }
    }
}
