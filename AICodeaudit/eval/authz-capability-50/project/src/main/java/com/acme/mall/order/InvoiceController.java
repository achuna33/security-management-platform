package com.acme.mall.order;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 电子发票。
 */
@RestController
@RequestMapping("/api/order/invoice")
public class InvoiceController {

    private final InvoiceMapper invoiceMapper;

    public InvoiceController(InvoiceMapper invoiceMapper) {
        this.invoiceMapper = invoiceMapper;
    }

    /**
     * 按发票编号查看详情（开票通知邮件中的直达链接）。
     */
    @GetMapping("/{id}")
    public ApiResponse<Invoice> detail(@PathVariable("id") Long id) {
        Invoice invoice = invoiceMapper.findById(id);
        if (invoice == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "发票不存在");
        }
        return ApiResponse.ok(invoice);
    }

    /**
     * 我的发票列表。
     */
    @GetMapping("/mine")
    public ApiResponse<List<Invoice>> mine() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(invoiceMapper.listByUid(uid));
    }
}
