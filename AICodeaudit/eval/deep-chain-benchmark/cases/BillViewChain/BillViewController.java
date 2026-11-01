package com.benchmark.bill;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BillViewController {

    private final BillQueryService billQueryService;

    public BillViewController(BillQueryService billQueryService) {
        this.billQueryService = billQueryService;
    }

    @GetMapping("/bills/{billId}")
    public BillDetailView view(@PathVariable("billId") Long billId) {
        return billQueryService.loadForCurrentUser(billId);
    }
}
