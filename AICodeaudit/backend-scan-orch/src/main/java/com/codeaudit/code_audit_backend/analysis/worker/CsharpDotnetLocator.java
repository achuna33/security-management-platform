package com.codeaudit.code_audit_backend.analysis.worker;

import org.springframework.util.StringUtils;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Locate the host {@code dotnet} on macOS / Linux / Windows without requiring it on PATH.
 */
public final class CsharpDotnetLocator {

    private CsharpDotnetLocator() {
    }

    public static String resolve(String configured) {
        if (StringUtils.hasText(configured) && !"dotnet".equalsIgnoreCase(configured.trim())) {
            return configured.trim();
        }
        for (String candidate : candidates()) {
            if (new File(candidate).isFile() && new File(candidate).canExecute()) {
                return candidate;
            }
        }
        return StringUtils.hasText(configured) ? configured.trim() : "dotnet";
    }

    static List<String> candidates() {
        List<String> list = new ArrayList<String>();
        String root = System.getenv("DOTNET_ROOT");
        if (StringUtils.hasText(root)) {
            list.add(root + File.separator + "dotnet");
            list.add(root + File.separator + "dotnet.exe");
        }
        String home = System.getProperty("user.home");
        if (StringUtils.hasText(home)) {
            list.add(home + File.separator + ".dotnet" + File.separator + "dotnet");
        }
        list.add("/opt/homebrew/bin/dotnet");
        list.add("/usr/local/share/dotnet/dotnet");
        list.add("/usr/local/bin/dotnet");
        list.add("/usr/bin/dotnet");
        String pf = System.getenv("ProgramFiles");
        if (StringUtils.hasText(pf)) {
            list.add(pf + "\\dotnet\\dotnet.exe");
        }
        String pf86 = System.getenv("ProgramFiles(x86)");
        if (StringUtils.hasText(pf86)) {
            list.add(pf86 + "\\dotnet\\dotnet.exe");
        }
        return list;
    }
}
