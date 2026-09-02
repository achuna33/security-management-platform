package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class PurlCoordinateParserTest {

    @Test
    void fromPurl_parsesMavenCoordinate() {
        ResolvedDependency dep = PurlCoordinateParser.fromPurl(
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "test");
        assertNotNull(dep);
        assertEquals("Maven", dep.getEcosystem());
        assertEquals("org.apache.logging.log4j:log4j-core", dep.getPackageName());
    }

    @Test
    void fromPurl_parsesNpmPackage() {
        ResolvedDependency dep = PurlCoordinateParser.fromPurl("pkg:npm/lodash@4.17.21", "test");
        assertEquals("npm", dep.getEcosystem());
        assertEquals("lodash", dep.getPackageName());
    }

    @Test
    void fromPurl_parsesMultiEcosystemPurls() {
        assertEquals(EcosystemNormalizer.PYPI,
                PurlCoordinateParser.fromPurl("pkg:pypi/requests@2.28.1", "t").getEcosystem());
        assertEquals(EcosystemNormalizer.CRATES_IO,
                PurlCoordinateParser.fromPurl("pkg:cargo/serde@1.0.0", "t").getEcosystem());
        assertEquals(EcosystemNormalizer.RUBYGEMS,
                PurlCoordinateParser.fromPurl("pkg:gem/rails@7.0.0", "t").getEcosystem());
        assertEquals(EcosystemNormalizer.NUGET,
                PurlCoordinateParser.fromPurl("pkg:nuget/Newtonsoft.Json@13.0.3", "t").getEcosystem());
    }
}
