package com.benchmark.invoice;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class InvoiceViewController {

    private final InvoiceQueryService invoiceQueryService;

    public InvoiceViewController(InvoiceQueryService invoiceQueryService) {
        this.invoiceQueryService = invoiceQueryService;
    }

    @GetMapping("/invoices/{invoiceId}")
    public InvoiceDetailView view(@PathVariable("invoiceId") Long invoiceId) {
        return invoiceQueryService.loadDetail(invoiceId);
    }
}
