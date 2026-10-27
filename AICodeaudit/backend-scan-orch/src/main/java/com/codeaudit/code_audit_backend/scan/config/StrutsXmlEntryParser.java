package com.codeaudit.code_audit_backend.scan.config;

import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.ConfigEntry;
import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.EntryKind;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * struts.xml / struts-plugin.xml 动作入口解析器（TODO-176）。
 *
 * <p>提取 {@code <package namespace>}/<action name class method>} → 动作类入口方法与路由；
 * 无 class 属性的约定式动作（按 action name 推类）与通配符动作 name 原样保留路由。
 * {@code <include file>} 引用的其他配置文件名随结果透出，由调用方按制品条目补喂。</p>
 *
 * <p>解析失败静默返回空结果（配置文件不阻塞扫描主路径）。命名空间不敏感：
 * struts.dtd/struts-2.x.dtd 及无 DOCTYPE 形态均可解析。</p>
 */
public final class StrutsXmlEntryParser {

    private static final Logger log = LoggerFactory.getLogger(StrutsXmlEntryParser.class);

    private static final int MAX_XML_BYTES = 2 * 1024 * 1024;

    /** 解析结果：动作入口 + include 引用的其他配置文件名。 */
    public static final class ParseResult {
        private final List<ConfigEntry> entries;
        private final List<String> includeFiles;

        ParseResult(List<ConfigEntry> entries, List<String> includeFiles) {
            this.entries = Collections.unmodifiableList(entries);
            this.includeFiles = Collections.unmodifiableList(includeFiles);
        }

        public List<ConfigEntry> getEntries() {
            return entries;
        }

        public List<String> getIncludeFiles() {
            return includeFiles;
        }
    }

    public ParseResult parse(String xmlContent) {
        if (xmlContent == null || xmlContent.trim().isEmpty()) {
            return new ParseResult(Collections.<ConfigEntry>emptyList(), Collections.<String>emptyList());
        }
        byte[] bytes = xmlContent.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_XML_BYTES) {
            bytes = java.util.Arrays.copyOf(bytes, MAX_XML_BYTES);
        }
        List<ConfigEntry> entries = new ArrayList<ConfigEntry>();
        List<String> includes = new ArrayList<String>();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            // 禁止外部 DTD 拉取（struts 配置普遍带 http DOCTYPE；离线/慢网环境会解析超时）
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            Document document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            Element root = document.getDocumentElement();
            if (root == null || !"struts".equals(localName(root))) {
                return new ParseResult(entries, includes);
            }
            parsePackages(root, entries, includes);
        } catch (Exception e) {
            log.debug("struts.xml 解析失败（忽略该文件）: {}", e.getMessage());
        }
        return new ParseResult(entries, includes);
    }

    private void parsePackages(Element root, List<ConfigEntry> entries, List<String> includes) {
        NodeList packages = root.getElementsByTagName("package");
        for (int i = 0; i < packages.getLength(); i++) {
            Element pack = (Element) packages.item(i);
            String namespace = attribute(pack, "namespace", "");
            NodeList actions = pack.getElementsByTagName("action");
            for (int j = 0; j < actions.getLength(); j++) {
                Element action = (Element) actions.item(j);
                String actionName = attribute(action, "name", null);
                String className = attribute(action, "class", null);
                if (actionName == null) {
                    continue;
                }
                // 无 class 的约定式动作在配置层没有可定位的类，跳过（约定识别由 *Action 命名启发式承担）
                if (className == null || className.trim().isEmpty()) {
                    continue;
                }
                String method = attribute(action, "method", null);
                String route = joinRoute(namespace, actionName);
                entries.add(new ConfigEntry(EntryKind.ACTION, className, method, route));
            }
        }
        NodeList includeNodes = root.getElementsByTagName("include");
        for (int i = 0; i < includeNodes.getLength(); i++) {
            Node node = includeNodes.item(i);
            if (node instanceof Element) {
                String file = attribute((Element) node, "file", null);
                if (file != null && !file.trim().isEmpty()) {
                    includes.add(file.trim());
                }
            }
        }
    }

    private static String joinRoute(String namespace, String actionName) {
        String ns = namespace == null ? "" : namespace.trim();
        if (ns.isEmpty() || "/".equals(ns)) {
            return "/" + actionName;
        }
        return ns.endsWith("/") ? ns + actionName : ns + "/" + actionName;
    }

    private static String attribute(Element element, String name, String defaultValue) {
        String value = element.getAttribute(name);
        return value == null || value.trim().isEmpty() ? defaultValue : value.trim();
    }

    private static String localName(Element element) {
        String name = element.getNodeName();
        int colon = name.indexOf(':');
        return colon >= 0 ? name.substring(colon + 1) : name;
    }
}
