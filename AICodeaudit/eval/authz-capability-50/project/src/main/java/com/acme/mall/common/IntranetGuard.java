package com.acme.mall.common;

import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;

import javax.servlet.http.HttpServletRequest;

/**
 * 内网来源判断，供运营报表类接口做办公网限制。
 */
@Component
public class IntranetGuard {

    private static final List<String> OFFICE_PREFIXES = Arrays.asList(
            "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
            "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
            "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.", "127.");

    /**
     * 前置代理会把原始客户端地址放入 X-Client-Addr 头，优先取该头判断。
     */
    public boolean fromOffice(HttpServletRequest request) {
        String clientAddr = request.getHeader("X-Client-Addr");
        if (clientAddr == null || clientAddr.isEmpty()) {
            clientAddr = request.getRemoteAddr();
        }
        for (String prefix : OFFICE_PREFIXES) {
            if (clientAddr.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }
}
