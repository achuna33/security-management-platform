package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.utils.SafeXmlParser;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class MavenPomParser {

    private final MavenPomResolver mavenPomResolver;

    public MavenPomParser() {
        this.mavenPomResolver = null;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public MavenPomParser(MavenPomResolver mavenPomResolver) {
        this.mavenPomResolver = mavenPomResolver;
    }

    public List<ResolvedDependency> parse(byte[] pomBytes, String sourcePath) {
        return parse(pomBytes, sourcePath, null);
    }

    public List<ResolvedDependency> parse(byte[] pomBytes, String sourcePath, Path scanRoot) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (pomBytes == null || pomBytes.length == 0) {
            return deps;
        }
        try {
            Document doc = parseDocument(pomBytes);
            if (doc == null) {
                return deps;
            }
            Element root = doc.getDocumentElement();
            if (root == null) {
                return deps;
            }
            Map<String, String> properties = parseProperties(root);
            Map<String, String> dependencyManagement = new HashMap<String, String>();
            if (scanRoot != null) {
                mergeParentContext(root, sourcePath, scanRoot, properties, dependencyManagement,
                        maxParentDepth());
                dependencyManagement.putAll(parseDependencyManagement(root, properties, scanRoot));
            }
            collectDependencies(root, "dependencies", sourcePath, properties, dependencyManagement, deps);
        } catch (Exception ex) {
            log.warn("Failed to parse pom {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    /**
     * 加载 BOM POM 的 dependencyManagement（供 Gradle {@code platform(...)} 等使用）。
     */
    public Map<String, String> loadBomDependencyManagement(String groupId, String artifactId, String version, Path scanRoot) {
        Map<String, String> managed = new HashMap<String, String>();
        if (!StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId) || !StringUtils.hasText(version)) {
            return managed;
        }
        byte[] bomBytes = resolvePom(groupId, artifactId, version, scanRoot);
        if (bomBytes == null) {
            return managed;
        }
        try {
            Document doc = parseDocument(bomBytes);
            if (doc == null || doc.getDocumentElement() == null) {
                return managed;
            }
            Map<String, String> properties = parseProperties(doc.getDocumentElement());
            managed.putAll(parseDependencyManagement(doc.getDocumentElement(), properties, scanRoot));
        } catch (Exception ex) {
            log.debug("Failed to load BOM {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
        }
        return managed;
    }

    private int maxParentDepth() {
        return mavenPomResolver != null
                ? mavenPomResolver.maxParentDepth()
                : MavenLocalPomResolver.maxParentDepth();
    }

    private byte[] resolvePom(String groupId, String artifactId, String version, Path scanRoot) {
        if (mavenPomResolver != null) {
            return mavenPomResolver.resolve(groupId, artifactId, version, scanRoot);
        }
        return MavenLocalPomResolver.resolve(groupId, artifactId, version, scanRoot);
    }

    private void mergeParentContext(
            Element root,
            String sourcePath,
            Path scanRoot,
            Map<String, String> properties,
            Map<String, String> dependencyManagement,
            int depthRemaining) {
        if (depthRemaining <= 0) {
            return;
        }
        try {
            byte[] parentBytes = loadParentPom(root, sourcePath, scanRoot);
            if (parentBytes == null) {
                return;
            }
            Document parentDoc = parseDocument(parentBytes);
            if (parentDoc == null || parentDoc.getDocumentElement() == null) {
                return;
            }
            Element parentRoot = parentDoc.getDocumentElement();
            String parentSourcePath = resolveParentSourcePath(root, sourcePath);
            mergeParentContext(parentRoot, parentSourcePath, scanRoot, properties, dependencyManagement,
                    depthRemaining - 1);
            Map<String, String> parentProps = parseProperties(parentRoot);
            Map<String, String> merged = new HashMap<String, String>(parentProps);
            merged.putAll(properties);
            properties.clear();
            properties.putAll(merged);
            dependencyManagement.putAll(parseDependencyManagement(parentRoot, properties, scanRoot));
        } catch (Exception ex) {
            log.debug("Parent POM merge skipped for {}: {}", sourcePath, ex.getMessage());
        }
    }

    private String resolveParentSourcePath(Element root, String sourcePath) {
        Element parent = directChild(root, "parent");
        if (parent == null) {
            return sourcePath;
        }
        String relativePath = textContent(parent, "relativePath");
        if (!StringUtils.hasText(relativePath)) {
            relativePath = "../pom.xml";
        } else if (relativePath.trim().isEmpty()) {
            return sourcePath;
        }
        Path childPath = Paths.get(sourcePath.replace('\\', '/'));
        Path parentPath;
        if (childPath.getParent() != null) {
            parentPath = childPath.getParent().resolve(relativePath.replace('\\', '/')).normalize();
        } else {
            parentPath = Paths.get(relativePath.replace('\\', '/')).normalize();
        }
        return parentPath.toString().replace('\\', '/');
    }

    private byte[] loadParentPom(Element root, String sourcePath, Path scanRoot) throws Exception {
        Element parent = directChild(root, "parent");
        if (parent == null) {
            return null;
        }
        String relativePath = textContent(parent, "relativePath");
        if (!StringUtils.hasText(relativePath)) {
            relativePath = "../pom.xml";
        } else if (relativePath.trim().isEmpty()) {
            return null;
        }
        Path childPath = Paths.get(sourcePath.replace('\\', '/'));
        Path parentPath;
        if (childPath.getParent() != null) {
            parentPath = childPath.getParent().resolve(relativePath.replace('\\', '/')).normalize();
        } else {
            parentPath = Paths.get(relativePath.replace('\\', '/')).normalize();
        }
        Path absolute = scanRoot.resolve(parentPath.toString()).normalize();
        if (Files.isRegularFile(absolute)) {
            return Files.readAllBytes(absolute);
        }
        String groupId = resolveProperty(textContent(parent, "groupId"), new HashMap<String, String>());
        String artifactId = resolveProperty(textContent(parent, "artifactId"), new HashMap<String, String>());
        String version = resolveProperty(textContent(parent, "version"), new HashMap<String, String>());
        return resolvePom(groupId, artifactId, version, scanRoot);
    }

    private Map<String, String> parseDependencyManagement(Element root, Map<String, String> properties, Path scanRoot) {
        Map<String, String> managed = new HashMap<String, String>();
        NodeList sections = root.getElementsByTagName("dependencyManagement");
        for (int s = 0; s < sections.getLength(); s++) {
            Node sectionNode = sections.item(s);
            if (!(sectionNode instanceof Element)) {
                continue;
            }
            NodeList dependencyNodes = ((Element) sectionNode).getElementsByTagName("dependency");
            for (int i = 0; i < dependencyNodes.getLength(); i++) {
                Node node = dependencyNodes.item(i);
                if (!(node instanceof Element)) {
                    continue;
                }
                Element dep = (Element) node;
                String type = textContent(dep, "type");
                String scope = textContent(dep, "scope");
                String groupId = resolveProperty(textContent(dep, "groupId"), properties);
                String artifactId = resolveProperty(textContent(dep, "artifactId"), properties);
                String version = resolveProperty(textContent(dep, "version"), properties);
                if ("import".equalsIgnoreCase(scope) && "pom".equalsIgnoreCase(type)) {
                    mergeImportedBom(groupId, artifactId, version, scanRoot, properties, managed);
                    continue;
                }
                String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
                if (coordinate != null && StringUtils.hasText(version)) {
                    managed.put(coordinate, version.trim());
                }
            }
        }
        return managed;
    }

    private void mergeImportedBom(
            String groupId,
            String artifactId,
            String version,
            Path scanRoot,
            Map<String, String> properties,
            Map<String, String> managed) {
        byte[] bomBytes = resolvePom(groupId, artifactId, version, scanRoot);
        if (bomBytes == null) {
            log.debug("BOM POM not found: {}:{}:{}", groupId, artifactId, version);
            return;
        }
        try {
            Document bomDoc = parseDocument(bomBytes);
            if (bomDoc == null || bomDoc.getDocumentElement() == null) {
                return;
            }
            managed.putAll(parseDependencyManagement(bomDoc.getDocumentElement(), properties, scanRoot));
        } catch (Exception ex) {
            log.debug("Failed to parse BOM {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
        }
    }

    private Document parseDocument(byte[] pomBytes) throws Exception {
        return SafeXmlParser.parse(pomBytes);
    }

    private Map<String, String> parseProperties(Element root) {
        Map<String, String> props = new HashMap<String, String>();
        NodeList sections = root.getElementsByTagName("properties");
        for (int s = 0; s < sections.getLength(); s++) {
            Node sectionNode = sections.item(s);
            if (!(sectionNode instanceof Element)) {
                continue;
            }
            Element section = (Element) sectionNode;
            NodeList children = section.getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                Node child = children.item(i);
                if (child instanceof Element) {
                    Element el = (Element) child;
                    String text = el.getTextContent();
                    if (StringUtils.hasText(text)) {
                        props.put(el.getTagName(), text.trim());
                    }
                }
            }
        }
        return props;
    }

    private void collectDependencies(
            Element root,
            String sectionTag,
            String sourcePath,
            Map<String, String> properties,
            Map<String, String> dependencyManagement,
            List<ResolvedDependency> deps) {
        NodeList sections = root.getElementsByTagName(sectionTag);
        for (int s = 0; s < sections.getLength(); s++) {
            Node sectionNode = sections.item(s);
            if (!(sectionNode instanceof Element)) {
                continue;
            }
            NodeList dependencyNodes = ((Element) sectionNode).getElementsByTagName("dependency");
            for (int i = 0; i < dependencyNodes.getLength(); i++) {
                Node node = dependencyNodes.item(i);
                if (!(node instanceof Element)) {
                    continue;
                }
                Element dep = (Element) node;
                if (dep.getParentNode() != sectionNode && !isDirectChild(dep, sectionNode)) {
                    continue;
                }
                String type = textContent(dep, "type");
                String scope = textContent(dep, "scope");
                if ("import".equalsIgnoreCase(scope) && "pom".equalsIgnoreCase(type)) {
                    continue;
                }
                String groupId = resolveProperty(textContent(dep, "groupId"), properties);
                String artifactId = resolveProperty(textContent(dep, "artifactId"), properties);
                String version = resolveProperty(textContent(dep, "version"), properties);
                if (!StringUtils.hasText(scope)) {
                    scope = "compile";
                }
                String coordinate = PackageCoordinateNormalizer.normalizeMavenCoordinate(groupId, artifactId);
                if (coordinate == null) {
                    continue;
                }
                boolean versionFromBom = false;
                if (!StringUtils.hasText(version) && dependencyManagement.containsKey(coordinate)) {
                    version = dependencyManagement.get(coordinate);
                    versionFromBom = true;
                }
                boolean unresolved = PackageCoordinateNormalizer.isUnresolvedVersion(version);
                String confidence = unresolved ? "unresolved" : "medium";
                deps.add(ResolvedDependency.builder()
                        .ecosystem("Maven")
                        .packageName(coordinate)
                        .version(StringUtils.hasText(version) ? version.trim() : null)
                        .scope(scope)
                        .sourcePath(sourcePath)
                        .direct("dependencies".equals(sectionTag))
                        .versionResolved(!unresolved && StringUtils.hasText(version))
                        .resolutionConfidence(confidence)
                        // 版本由 dependencyManagement（父 POM/BOM）补全时标注 bom，供 SCA/对话区分版本口径
                        .resolutionSource(versionFromBom && StringUtils.hasText(version) && !unresolved
                                ? "bom" : "manifest")
                        .build());
            }
        }
    }

    private Element directChild(Element parent, String tagName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child instanceof Element && tagName.equals(((Element) child).getTagName())) {
                return (Element) child;
            }
        }
        return null;
    }

    private String resolveProperty(String value, Map<String, String> properties) {
        if (!StringUtils.hasText(value) || properties == null || properties.isEmpty()) {
            return value;
        }
        String trimmed = value.trim();
        if (trimmed.startsWith("${") && trimmed.endsWith("}")) {
            String key = trimmed.substring(2, trimmed.length() - 1);
            String resolved = properties.get(key);
            if (StringUtils.hasText(resolved)) {
                return resolved.trim();
            }
        }
        return value;
    }

    private boolean isDirectChild(Element dep, Node sectionNode) {
        Node parent = dep.getParentNode();
        while (parent != null) {
            if (parent == sectionNode) {
                return true;
            }
            if ("dependency".equals(parent.getNodeName())) {
                return false;
            }
            parent = parent.getParentNode();
        }
        return false;
    }

    private String textContent(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0) {
            return null;
        }
        Node first = nodes.item(0);
        if (first == null || first.getParentNode() != parent) {
            for (int i = 0; i < nodes.getLength(); i++) {
                Node candidate = nodes.item(i);
                if (candidate != null && candidate.getParentNode() == parent) {
                    return candidate.getTextContent() != null ? candidate.getTextContent().trim() : null;
                }
            }
            return null;
        }
        return first.getTextContent() != null ? first.getTextContent().trim() : null;
    }
}
