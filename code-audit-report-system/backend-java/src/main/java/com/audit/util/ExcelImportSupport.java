package com.audit.util;

import org.apache.poi.openxml4j.util.ZipSecureFile;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;

import java.io.IOException;
import java.io.InputStream;

/**
 * Helpers for parsing large Excel exports (e.g. monitoring alert workbooks with huge shared strings).
 */
public final class ExcelImportSupport {
    private static volatile boolean zipConfigured;
    /** JDK 8/11 treat 0 as a zero-byte cap; use a large value instead of "unlimited". */
    private static final String LARGE_XML_LIMIT = String.valueOf(Integer.MAX_VALUE);

    private ExcelImportSupport() {
    }

    /**
     * Raise JDK XML entity limits and relax POI zip checks before opening large .xlsx files.
     */
    public static void configureLargeWorkbookParsing() {
        ensureLargeXmlLimits();
        configureZipSecureFileOnce();
    }

    public static Workbook openWorkbook(InputStream inputStream) throws IOException {
        configureLargeWorkbookParsing();
        return WorkbookFactory.create(inputStream);
    }

    private static void configureZipSecureFileOnce() {
        if (zipConfigured) {
            return;
        }
        synchronized (ExcelImportSupport.class) {
            if (zipConfigured) {
                return;
            }
            ZipSecureFile.setMinInflateRatio(0.001d);
            zipConfigured = true;
        }
    }

    private static void ensureLargeXmlLimits() {
        // Re-apply on every open: a previous build may have set these to "0" at startup.
        ensureLargeXmlLimit("jdk.xml.maxGeneralEntitySizeLimit");
        ensureLargeXmlLimit("jdk.xml.totalEntitySizeLimit");
        ensureLargeXmlLimit("jdk.xml.maxXMLNameLimit");
        ensureLargeXmlLimit("jdk.xml.entityExpansionLimit");
    }

    private static void ensureLargeXmlLimit(String key) {
        String current = System.getProperty(key);
        if (current == null || "0".equals(current)) {
            System.setProperty(key, LARGE_XML_LIMIT);
        }
    }
}
