package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvAffectedVersionParserTest {

    @Test
    void parseRangeEvents_pairsIntroducedAndFixedAcrossEvents() {
        JSONArray events = JSON.parseArray("["
                + "{\"introduced\":\"0\"},"
                + "{\"fixed\":\"4.17.21\"}"
                + "]");
        List<String> labels = new java.util.ArrayList<String>();
        OsvAffectedVersionParser.appendRangeEvents(labels, events);
        assertEquals(1, labels.size());
        assertEquals("[0, 4.17.21)", labels.get(0));
    }

    @Test
    void extractFromVulnForPackage_matchesLodashAdvisory() {
        String json = "{"
                + "\"id\":\"GHSA-test\","
                + "\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},"
                + "\"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.21\"}]}],"
                + "\"versions\":[\"4.17.19\"]}]}";
        JSONObject vuln = JSON.parseObject(json);

        List<String> labels = OsvAffectedVersionParser.extractFromVulnForPackage(vuln, "npm", "lodash");

        assertTrue(labels.contains("4.17.19"));
        assertTrue(labels.contains("[0, 4.17.21)"));
    }

    @Test
    void computeSafeVersion_ignoresBareAffectedVersions() {
        String safe = ComponentVersionAdvisor.computeSafeVersion(Arrays.asList(
                "4.17.19",
                "4.17.20",
                "[0, 4.17.21)"
        ));
        assertEquals("4.17.21", safe);
    }

    @Test
    void computeSafeVersion_returnsNullWhenOnlyAffectedVersionsListed() {
        assertNull(ComponentVersionAdvisor.computeSafeVersion(Arrays.asList("4.17.19", "4.17.20")));
    }
}
