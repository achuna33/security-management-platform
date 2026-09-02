package com.audit.service;

import com.audit.model.Vulnerability;
import com.audit.repository.VulnerabilityRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnNumberAssignServiceTest {

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;

    @InjectMocks
    private VulnNumberAssignService service;

    @Test
    void assignsManualNumberWhenNoScannerSourceExists() {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setId(42L);
        when(vulnerabilityRepository.save(vulnerability)).thenReturn(vulnerability);

        Vulnerability saved = service.ensureAssigned(vulnerability);

        assertEquals("AVUL-MANUAL-00000042", saved.getVulnNo());
        verify(vulnerabilityRepository).save(vulnerability);
    }

    @Test
    void assignsSastNumberForSastSourceRows() {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setId(7L);
        vulnerability.setSourceScanner("AICodeaudit-SAST");
        when(vulnerabilityRepository.save(vulnerability)).thenReturn(vulnerability);

        service.ensureAssigned(vulnerability);

        assertEquals("AVUL-SAST-00000007", vulnerability.getVulnNo());
    }

    @Test
    void movesLegacyIncomingNumberToExternalTicket() {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnNo("VUL-001");

        service.normalizeIncomingNumber(vulnerability);

        assertNull(vulnerability.getVulnNo());
        assertEquals("VUL-001", vulnerability.getExternalTicketId());
    }

    @Test
    void backfillsMissingNumbers() {
        Vulnerability first = new Vulnerability();
        first.setId(1L);
        Vulnerability second = new Vulnerability();
        second.setId(2L);
        second.setSourceScanner("SCA");
        when(vulnerabilityRepository.findMissingVulnNoForBackfill()).thenReturn(Arrays.asList(first, second));
        when(vulnerabilityRepository.save(first)).thenReturn(first);
        when(vulnerabilityRepository.save(second)).thenReturn(second);

        int updated = service.backfillMissingVulnNos();

        assertEquals(2, updated);
        assertEquals("AVUL-MANUAL-00000001", first.getVulnNo());
        assertEquals("AVUL-SCA-00000002", second.getVulnNo());
    }
}
