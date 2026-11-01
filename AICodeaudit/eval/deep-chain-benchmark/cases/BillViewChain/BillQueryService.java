package com.benchmark.bill;

import org.springframework.stereotype.Service;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class BillQueryService {

    private final BillRepository billRepository;

    public BillQueryService(BillRepository billRepository) {
        this.billRepository = billRepository;
    }

    public BillDetailView loadForCurrentUser(Long billId) {
        HttpServletRequest request = ((ServletRequestAttributes)
                RequestContextHolder.currentRequestAttributes()).getRequest();
        Long currentUserId = (Long) request.getSession().getAttribute("uid");
        Bill bill = billRepository.findById(billId);
        if (bill == null || !currentUserId.equals(bill.getOwnerId())) {
            throw new SecurityException("not owner");
        }
        return BillDetailView.of(bill);
    }
}
