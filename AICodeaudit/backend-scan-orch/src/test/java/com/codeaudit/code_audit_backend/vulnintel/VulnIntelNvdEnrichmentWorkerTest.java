package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.IntConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * NVD 补强编排单测：sleep/HTTP 留在事务外（enrichAll 不得再挂 @Transactional），
 * 落库一律走 VulnIntelNvdEnrichBatchWriter 独立短事务。
 */
class VulnIntelNvdEnrichmentWorkerTest {

    private VulnIntelEntryRepository entryRepository;
    private CveMetadataRepository cveMetadataRepository;
    private VulnIntelNvdClient nvdClient;
    private VulnIntelNvdEnrichBatchWriter enrichBatchWriter;
    private VulnIntelNvdEnrichmentWorker worker;

    @BeforeEach
    void setUp() {
        entryRepository = Mockito.mock(VulnIntelEntryRepository.class);
        cveMetadataRepository = Mockito.mock(CveMetadataRepository.class);
        nvdClient = Mockito.mock(VulnIntelNvdClient.class);
        enrichBatchWriter = Mockito.mock(VulnIntelNvdEnrichBatchWriter.class);
        worker = new VulnIntelNvdEnrichmentWorker(entryRepository, cveMetadataRepository, nvdClient, enrichBatchWriter);
        when(nvdClient.getRequestDelayMs()).thenReturn(0L);
    }

    private void stubCveIds(String... cveIds) {
        List<String> column = cveIds.length == 0 ? Collections.<String>emptyList() : Arrays.asList(cveIds);
        when(entryRepository.findCveIdsColumn()).thenReturn(column);
    }

    private CveMetadata metadata(String cveId, LocalDateTime syncedAt) {
        CveMetadata meta = new CveMetadata();
        meta.setCveId(cveId);
        meta.setSyncedAt(syncedAt);
        return meta;
    }

    @Test
    void enrichAllMustNotOpenMethodLevelTransaction() throws Exception {
        boolean annotated = VulnIntelNvdEnrichmentWorker.class
                .getMethod("enrichAll", IntConsumer.class)
                .isAnnotationPresent(org.springframework.transaction.annotation.Transactional.class);
        assertFalse(annotated, "enrichAll 必须保持无 @Transactional，HTTP/限速不得包进事务");
    }

    @Test
    void freshCachedMetadataAppliedWithoutNvdCall() throws Exception {
        stubCveIds("CVE-2024-1111,CVE-2024-2222");
        CveMetadata cached = metadata("CVE-2024-1111", LocalDateTime.now().minusDays(1));
        when(cveMetadataRepository.findById("CVE-2024-1111")).thenReturn(Optional.of(cached));
        when(cveMetadataRepository.findById("CVE-2024-2222")).thenReturn(Optional.of(cached));
        when(enrichBatchWriter.apply(cached)).thenReturn(2);

        VulnIntelNvdEnrichmentWorker.EnrichCounts counts = worker.enrichAll(null);

        verify(nvdClient, never()).fetchCveMetadata(anyString());
        verify(enrichBatchWriter, times(2)).apply(cached);
        verify(enrichBatchWriter, never()).saveAndApply(any(CveMetadata.class));
        assertEquals(2, counts.cveCandidates);
        assertEquals(4, counts.entriesUpdated);
        assertEquals(0, counts.cveFailed);
        assertEquals(0, counts.cveFetched);
    }

    @Test
    void expiredMetadataFetchedThenSavedAndApplied() throws Exception {
        stubCveIds("CVE-2024-1111");
        CveMetadata stale = metadata("CVE-2024-1111", LocalDateTime.now().minusDays(8));
        when(cveMetadataRepository.findById("CVE-2024-1111")).thenReturn(Optional.of(stale));
        CveMetadata fetched = metadata("CVE-2024-1111", LocalDateTime.now());
        when(nvdClient.fetchCveMetadata("CVE-2024-1111")).thenReturn(fetched);
        when(enrichBatchWriter.saveAndApply(fetched)).thenReturn(3);

        VulnIntelNvdEnrichmentWorker.EnrichCounts counts = worker.enrichAll(null);

        verify(nvdClient, times(1)).fetchCveMetadata("CVE-2024-1111");
        verify(enrichBatchWriter, times(1)).saveAndApply(fetched);
        verify(enrichBatchWriter, never()).apply(any(CveMetadata.class));
        assertEquals(1, counts.cveFetched);
        assertEquals(3, counts.entriesUpdated);
        assertEquals(0, counts.cveFailed);
    }

    @Test
    void fetchFailureAndNullResultCountAsFailedAndContinue() throws Exception {
        stubCveIds("CVE-2024-1111,CVE-2024-2222");
        when(cveMetadataRepository.findById(anyString())).thenReturn(Optional.<CveMetadata>empty());
        when(nvdClient.fetchCveMetadata("CVE-2024-1111")).thenThrow(new RuntimeException("nvd down"));
        when(nvdClient.fetchCveMetadata("CVE-2024-2222")).thenReturn(null);

        VulnIntelNvdEnrichmentWorker.EnrichCounts counts = worker.enrichAll(null);

        verify(nvdClient, times(1)).fetchCveMetadata("CVE-2024-2222");
        assertEquals(2, counts.cveFailed);
        assertEquals(0, counts.cveFetched);
        assertEquals(0, counts.entriesUpdated);
    }

    @Test
    void maxCvesLimitStopsEarly() throws Exception {
        stubCveIds("CVE-2024-1111,CVE-2024-2222");
        CveMetadata cached = metadata("CVE-2024-1111", LocalDateTime.now());
        when(cveMetadataRepository.findById(anyString())).thenReturn(Optional.of(cached));
        when(enrichBatchWriter.apply(cached)).thenReturn(1);
        ReflectionTestUtils.setField(worker, "maxCves", 1);

        VulnIntelNvdEnrichmentWorker.EnrichCounts counts = worker.enrichAll(null);

        verify(enrichBatchWriter, times(1)).apply(cached);
        assertEquals(2, counts.cveCandidates);
        assertEquals(1, counts.entriesUpdated);
    }

    @Test
    void progressCallbackNotifiedAtStartAndEnd() throws Exception {
        stubCveIds("CVE-2024-1111");
        CveMetadata cached = metadata("CVE-2024-1111", LocalDateTime.now());
        when(cveMetadataRepository.findById("CVE-2024-1111")).thenReturn(Optional.of(cached));
        when(enrichBatchWriter.apply(cached)).thenReturn(1);
        IntConsumer callback = Mockito.mock(IntConsumer.class);

        worker.enrichAll(callback);

        verify(callback, times(1)).accept(0);
        verify(callback, times(1)).accept(1);
    }

    @Test
    void cveIdCollectionNormalizesAndFiltersNonCveTokens() throws Exception {
        stubCveIds("cve-2024-1111, GHSA-xx ", "CVE-2024-2222");
        when(cveMetadataRepository.findById(anyString())).thenReturn(Optional.<CveMetadata>empty());
        when(nvdClient.fetchCveMetadata(anyString())).thenReturn(null);

        VulnIntelNvdEnrichmentWorker.EnrichCounts counts = worker.enrichAll(null);

        verify(nvdClient).fetchCveMetadata("CVE-2024-1111");
        verify(nvdClient).fetchCveMetadata("CVE-2024-2222");
        verify(nvdClient, never()).fetchCveMetadata("GHSA-XX");
        assertEquals(2, counts.cveCandidates);
    }
}
