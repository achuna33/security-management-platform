package com.codeaudit.code_audit_backend.scan.config;

import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.ConfigEntry;
import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.EntryKind;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * web.xml 声明式入口解析器（TODO-177）。
 *
 * <p>提取 servlet/servlet-mapping、filter/filter-mapping、listener 声明：
 * 类 FQN + urlPattern 路由。多份 web.xml（fat jar 内嵌）各自解析后合并。
 * 解析失败静默返回空结果（不阻塞扫描主路径）。</p>
 */
public final class WebXmlEntryParser {

    private static final Logger log = LoggerFactory.getLogger(WebXmlEntryParser.class);

    private static final int MAX_XML_BYTES = 2 * 1024 * 1024;

    public List<ConfigEntry> parse(String xmlContent) {
        if (xmlContent == null || xmlContent.trim().isEmpty()) {
            return Collections.emptyList();
        }
        byte[] bytes = xmlContent.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_XML_BYTES) {
            bytes = java.util.Arrays.copyOf(bytes, MAX_XML_BYTES);
        }
        List<ConfigEntry> entries = new ArrayList<ConfigEntry>();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            // 禁止外部 DTD 拉取（javaee web-app DOCTYPE；离线/慢网环境会解析超时）
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            Document document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            Element root = document.getDocumentElement();
            if (root == null || !"web-app".equals(localName(root))) {
                return entries;
            }
            Map<String, StringBuilder> servletRoutes = mappings(root, "servlet-mapping", "servlet-name");
            Map<String, StringBuilder> filterRoutes = mappings(root, "filter-mapping", "filter-name");
            collectNamed(root, "servlet", entries, EntryKind.SERVLET, servletRoutes);
            collectNamed(root, "filter", entries, EntryKind.FILTER, filterRoutes);
            NodeList listeners = root.getElementsByTagName("listener");
            for (int i = 0; i < listeners.getLength(); i++) {
                Element listener = (Element) listeners.item(i);
                String className = firstText(listener, "listener-class");
                if (className != null) {
                    entries.add(new ConfigEntry(EntryKind.LISTENER, className, null, null));
                }
            }
        } catch (Exception e) {
            log.debug("web.xml 解析失败（忽略该文件）: {}", e.getMessage());
        }
        return entries;
    }

    private void collectNamed(Element root, String tag, List<ConfigEntry> entries,
            EntryKind kind, Map<String, StringBuilder> routes) {
        NodeList nodes = root.getElementsByTagName(tag);
        for (int i = 0; i < nodes.getLength(); i++) {
            Element node = (Element) nodes.item(i);
            String className = firstText(node, tag + "-class");
            if (className == null) {
                continue;
            }
            String name = firstText(node, tag + "-name");
            StringBuilder routeBuilder = name != null ? routes.get(name) : null;
            String route = routeBuilder != null ? routeBuilder.toString() : null;
            entries.add(new ConfigEntry(kind, className, null, route));
        }
    }

    /** <servlet-mapping>/<filter-mapping> 的 url-pattern 按组件名归并（多 pattern 逗号连接）。 */
    private Map<String, StringBuilder> mappings(Element root, String mappingTag, String nameTag) {
        Map<String, StringBuilder> routes = new LinkedHashMap<String, StringBuilder>();
        NodeList nodes = root.getElementsByTagName(mappingTag);
        for (int i = 0; i < nodes.getLength(); i++) {
            Element mapping = (Element) nodes.item(i);
            String name = firstText(mapping, nameTag);
            String pattern = firstText(mapping, "url-pattern");
            if (name == null || pattern == null) {
                continue;
            }
            StringBuilder builder = routes.get(name);
            if (builder == null) {
                builder = new StringBuilder();
                routes.put(name, builder);
            } else {
                builder.append(',');
            }
            builder.append(pattern);
        }
        return routes;
    }

    private static String firstText(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0) {
            return null;
        }
        String text = nodes.item(0).getTextContent();
        return text == null || text.trim().isEmpty() ? null : text.trim();
    }

    private static String localName(Element element) {
        String name = element.getNodeName();
        int colon = name.indexOf(':');
        return colon >= 0 ? name.substring(colon + 1) : name;
    }
}
