package com.audit.filter;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequestLoggingFilterTest {

    @Test
    void omitsSensitiveHeadersAndRedactsSensitiveQueryValues() throws Exception {
        Logger logger = (Logger) LoggerFactory.getLogger(RequestLoggingFilter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);

        try {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/test");
            request.setQueryString("status=open&token=query-secret");
            request.addHeader("Authorization", "Bearer jwt-secret");
            request.addHeader("X-Integration-Token", "integration-secret");
            request.addHeader("Cookie", "session=cookie-secret");
            request.addHeader("User-Agent", "test-client");
            MockHttpServletResponse response = new MockHttpServletResponse();

            new RequestLoggingFilter().doFilter(request, response, new MockFilterChain());

            String logs = appender.list.stream()
                    .filter(event -> event.getLevel() == Level.INFO)
                    .map(ILoggingEvent::getFormattedMessage)
                    .collect(Collectors.joining("\n"));
            assertTrue(logs.contains("User-Agent: test-client"));
            assertTrue(logs.contains("status=open&token=[REDACTED]"));
            assertFalse(logs.contains("jwt-secret"));
            assertFalse(logs.contains("integration-secret"));
            assertFalse(logs.contains("cookie-secret"));
            assertFalse(logs.contains("query-secret"));
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }
}
