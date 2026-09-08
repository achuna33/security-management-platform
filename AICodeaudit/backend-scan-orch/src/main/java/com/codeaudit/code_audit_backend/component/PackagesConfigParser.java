package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.utils.SafeXmlParser;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
@Slf4j
public class PackagesConfigParser {

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        try {
            Document doc = SafeXmlParser.parse(bytes);
            Element root = doc.getDocumentElement();
            if (root == null) {
                return deps;
            }
            Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
            NodeList packages = root.getElementsByTagName("package");
            for (int i = 0; i < packages.getLength(); i++) {
                Node node = packages.item(i);
                if (!(node instanceof Element)) {
                    continue;
                }
                Element pkg = (Element) node;
                String id = pkg.getAttribute("id");
                String version = pkg.getAttribute("version");
                if (!StringUtils.hasText(id) || !StringUtils.hasText(version)) {
                    continue;
                }
                ResolvedDependency dep = DependencyBuilders.lock(
                        EcosystemNormalizer.NUGET, id.trim(), version.trim(), sourcePath, true, "runtime");
                deduped.put(dep.dedupeKey(), dep);
            }
            deps.addAll(deduped.values());
        } catch (Exception ex) {
            log.warn("Failed to parse packages.config {}: {}", sourcePath, ex.getMessage());
        }
        return deps;
    }
}
