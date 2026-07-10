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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class CsProjParser {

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
            Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
            collectPackageReferences(root, sourcePath, deduped);
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse csproj {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }

    private void collectPackageReferences(Element root, String sourcePath, Map<String, ResolvedDependency> deduped) {
        NodeList nodes = root.getElementsByTagName("PackageReference");
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (!(node instanceof Element)) {
                continue;
            }
            Element ref = (Element) node;
            String include = ref.getAttribute("Include");
            if (!StringUtils.hasText(include)) {
                include = ref.getAttribute("Update");
            }
            String version = ref.getAttribute("Version");
            if (!StringUtils.hasText(version)) {
                NodeList versionNodes = ref.getElementsByTagName("Version");
                if (versionNodes.getLength() > 0 && versionNodes.item(0) != null) {
                    version = versionNodes.item(0).getTextContent();
                }
            }
            if (!StringUtils.hasText(include) || !StringUtils.hasText(version)) {
                continue;
            }
            if (!PackageJsonParser.looksLikeExactVersion(version.trim())) {
                continue;
            }
            ResolvedDependency dep = DependencyBuilders.manifest(
                    EcosystemNormalizer.NUGET, include.trim(), version.trim(), sourcePath, true, "runtime");
            deduped.put(dep.dedupeKey(), dep);
        }
    }
}
