package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * 解析 Apache Ivy {@code ivy.xml} 依赖声明（Ant / Gradle Ivy 插件等）。
 */
@Component
@Slf4j
public class IvyDependencyParser {

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setNamespaceAware(false);
            Document doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            Element root = doc.getDocumentElement();
            if (root == null) {
                return deps;
            }
            collectDependencies(root, "dependencies", sourcePath, deps);
            collectDependencies(root, "dependency", sourcePath, deps);
        } catch (Exception ex) {
            log.warn("Failed to parse ivy {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectDependencies(Element root, String tag, String sourcePath, List<ResolvedDependency> deps) {
        NodeList nodes = root.getElementsByTagName(tag);
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (!(node instanceof Element)) {
                continue;
            }
            Element element = (Element) node;
            if ("dependency".equals(tag)) {
                addDependency(element, sourcePath, deps);
                continue;
            }
            NodeList children = element.getElementsByTagName("dependency");
            for (int j = 0; j < children.getLength(); j++) {
                Node child = children.item(j);
                if (child instanceof Element && child.getParentNode() == element) {
                    addDependency((Element) child, sourcePath, deps);
                }
            }
        }
    }

    private void addDependency(Element dep, String sourcePath, List<ResolvedDependency> deps) {
        String org = dep.getAttribute("org");
        String name = dep.getAttribute("name");
        String rev = dep.getAttribute("rev");
        if (!StringUtils.hasText(org) && dep.hasAttribute("organisation")) {
            org = dep.getAttribute("organisation");
        }
        String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(org, name);
        if (coordinate == null) {
            return;
        }
        String conf = dep.getAttribute("conf");
        String scope = StringUtils.hasText(conf) && conf.toLowerCase().contains("test") ? "test" : "compile";
        boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(rev);
        deps.add(ResolvedDependency.builder()
                .ecosystem("Maven")
                .packageName(coordinate)
                .version(StringUtils.hasText(rev) ? rev.trim() : null)
                .scope(scope)
                .sourcePath(sourcePath)
                .direct(true)
                .versionResolved(!unresolved && StringUtils.hasText(rev))
                .resolutionConfidence(unresolved ? "unresolved" : "medium")
                .resolutionSource("manifest")
                .build());
    }
}
