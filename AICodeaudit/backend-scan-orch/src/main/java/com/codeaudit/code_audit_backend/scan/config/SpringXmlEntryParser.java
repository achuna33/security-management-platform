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
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Spring XML 声明式入口解析器（J04-1）：老 Spring MVC（XML 配置式一代）与 Dubbo XML 服务声明。
 *
 * <p>覆盖 {@code *-servlet.xml} / {@code applicationContext*.xml} 中的：
 * <ul>
 *   <li>handler bean（类名 *Controller / *Command / *Form 或被 SimpleUrlHandlerMapping 引用）；</li>
 *   <li>{@code SimpleUrlHandlerMapping} 的 {@code <prop key="/path">beanId</prop>} 路由；</li>
 *   <li>{@code <mvc:view-controller path="/x"/>} 路由（无类，仅登记路由事实）；</li>
 *   <li>{@code <dubbo:service interface ref>} → 实现 bean 类（route 存接口 FQN）。</li>
 * </ul>
 * 非 Spring/dubbo 形态的 XML（根元素非 beans）静默返回空。</p>
 */
public final class SpringXmlEntryParser {

    private static final Logger log = LoggerFactory.getLogger(SpringXmlEntryParser.class);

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
            // 禁止外部 DTD/XSD 拉取（spring-beans DOCTYPE；离线/慢网环境会解析超时）
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            Document document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            Element root = document.getDocumentElement();
            if (root == null || !"beans".equals(localName(root))) {
                return entries;
            }
            Map<String, String> beanClasses = beanClassesById(root);
            collectHandlerMappings(root, beanClasses, entries);
            collectViewControllerRoutes(root, entries);
            collectDubboServices(root, beanClasses, entries);
            collectControllerBeans(root, beanClasses, entries);
        } catch (Exception e) {
            log.debug("Spring XML 解析失败（忽略该文件）: {}", e.getMessage());
        }
        return entries;
    }

    /** 文档内 <bean id class> 索引（dubbo ref / mapping 引用解析用）。 */
    private static Map<String, String> beanClassesById(Element root) {
        Map<String, String> classes = new HashMap<String, String>();
        NodeList beans = root.getElementsByTagName("bean");
        for (int i = 0; i < beans.getLength(); i++) {
            Element bean = (Element) beans.item(i);
            String id = firstNonEmpty(bean.getAttribute("id"), bean.getAttribute("name"));
            String className = bean.getAttribute("class");
            if (!id.isEmpty() && !className.isEmpty()) {
                classes.put(id, className.trim());
            }
        }
        return classes;
    }

    /** SimpleUrlHandlerMapping 的 <prop key="/path">beanId</prop> → 路由入口。 */
    private void collectHandlerMappings(Element root, Map<String, String> beanClasses,
            List<ConfigEntry> entries) {
        NodeList beans = root.getElementsByTagName("bean");
        for (int i = 0; i < beans.getLength(); i++) {
            Element bean = (Element) beans.item(i);
            String className = bean.getAttribute("class");
            if (className == null || !className.contains("HandlerMapping")) {
                continue;
            }
            NodeList props = bean.getElementsByTagName("prop");
            for (int j = 0; j < props.getLength(); j++) {
                Element prop = (Element) props.item(j);
                String route = prop.getAttribute("key");
                String beanRef = prop.getTextContent() == null ? "" : prop.getTextContent().trim();
                if (route.isEmpty() || beanRef.isEmpty()) {
                    continue;
                }
                String targetClass = beanClasses.get(beanRef);
                if (targetClass != null) {
                    entries.add(new ConfigEntry(EntryKind.SPRING_XML, targetClass, null, route.trim()));
                } else {
                    entries.add(new ConfigEntry(EntryKind.SPRING_XML, beanRef, null, route.trim()));
                }
            }
        }
    }

    /** <mvc:view-controller path="/x"/>：仅路由事实（无控制器类）。 */
    private void collectViewControllerRoutes(Element root, List<ConfigEntry> entries) {
        NodeList viewControllers = root.getElementsByTagName("mvc:view-controller");
        for (int i = 0; i < viewControllers.getLength(); i++) {
            Element viewController = (Element) viewControllers.item(i);
            String path = viewController.getAttribute("path");
            if (!path.isEmpty()) {
                // 无类可挂：登记到占位类名，供全局上下文透出路由事实
                entries.add(new ConfigEntry(EntryKind.SPRING_XML, "mvc:view-controller", null, path.trim()));
            }
        }
    }

    /** <dubbo:service interface ref="beanId"> → 实现 bean 类（route=接口 FQN）。 */
    private void collectDubboServices(Element root, Map<String, String> beanClasses,
            List<ConfigEntry> entries) {
        NodeList services = root.getElementsByTagName("dubbo:service");
        for (int i = 0; i < services.getLength(); i++) {
            Element service = (Element) services.item(i);
            String interfaceName = service.getAttribute("interface");
            String ref = firstNonEmpty(service.getAttribute("ref"), service.getAttribute("class"));
            if (ref.isEmpty()) {
                continue;
            }
            String implClass = beanClasses.get(ref) != null ? beanClasses.get(ref) : ref;
            entries.add(new ConfigEntry(EntryKind.DUBBO_SERVICE, implClass, null,
                    interfaceName.isEmpty() ? null : interfaceName.trim()));
        }
    }

    /** 老一代控制器命名约定的 handler bean（未被 mapping 引用也登记，route 为空）。 */
    private void collectControllerBeans(Element root, Map<String, String> beanClasses,
            List<ConfigEntry> entries) {
        for (Map.Entry<String, String> bean : beanClasses.entrySet()) {
            String simple = simpleName(bean.getValue());
            if (simple.endsWith("Controller") || simple.endsWith("Command")
                    || simple.endsWith("FormController") || simple.endsWith("Form")) {
                entries.add(new ConfigEntry(EntryKind.SPRING_XML, bean.getValue(), null, null));
            }
        }
    }

    private static String simpleName(String className) {
        int dot = className.lastIndexOf('.');
        return dot >= 0 ? className.substring(dot + 1) : className;
    }

    private static String firstNonEmpty(String a, String b) {
        return a != null && !a.trim().isEmpty() ? a.trim()
                : (b != null ? b.trim() : "");
    }

    private static String localName(Element element) {
        String name = element.getNodeName();
        int colon = name.indexOf(':');
        return colon >= 0 ? name.substring(colon + 1) : name;
    }
}
