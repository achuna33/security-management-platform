package com.benchmark.invoice;

import org.springframework.stereotype.Service;

@Service
public class InvoiceQueryService {

    private final InvoiceRepository invoiceRepository;

    public InvoiceQueryService(InvoiceRepository invoiceRepository) {
        this.invoiceRepository = invoiceRepository;
    }

    public InvoiceDetailView loadDetail(Long invoiceId) {
        Invoice invoice = invoiceRepository.findById(invoiceId);
        return InvoiceDetailView.of(invoice);
    }
}
