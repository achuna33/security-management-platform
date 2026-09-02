package com.audit.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.PathResourceResolver;
import org.springframework.web.servlet.resource.ResourceResolverChain;

import javax.servlet.http.HttpServletRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

/**
 * Serve built SPA from an external directory (offline/native package).
 * Set {@code app.frontend.dir} to the folder that contains {@code index.html}.
 */
@Configuration
public class SpaWebConfig implements WebMvcConfigurer {

    @Value("${app.frontend.dir:}")
    private String frontendDir;

    private Path resolvedFrontendDir() {
        if (!StringUtils.hasText(frontendDir)) {
            return null;
        }
        Path path = Paths.get(frontendDir).toAbsolutePath().normalize();
        if (!Files.isDirectory(path) || !Files.isRegularFile(path.resolve("index.html"))) {
            return null;
        }
        return path;
    }

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        Path dir = resolvedFrontendDir();
        if (dir == null) {
            return;
        }
        String location = dir.toUri().toString();
        if (!location.endsWith("/")) {
            location = location + "/";
        }
        registry.addResourceHandler("/**")
                .addResourceLocations(location)
                .resourceChain(true)
                .addResolver(new PathResourceResolver() {
                    @Override
                    protected Resource resolveResourceInternal(
                            HttpServletRequest request,
                            String requestPath,
                            List<? extends Resource> locations,
                            ResourceResolverChain chain) {
                        Resource resource = super.resolveResourceInternal(request, requestPath, locations, chain);
                        if (resource != null && resource.exists() && resource.isReadable()) {
                            return resource;
                        }
                        // SPA fallback: non-file routes → index.html
                        if (requestPath.startsWith("api/") || requestPath.contains(".")) {
                            return null;
                        }
                        return super.resolveResourceInternal(request, "index.html", locations, chain);
                    }
                });
    }

    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        Path dir = resolvedFrontendDir();
        if (dir == null) {
            return;
        }
        registry.addViewController("/").setViewName("forward:/index.html");
    }
}
