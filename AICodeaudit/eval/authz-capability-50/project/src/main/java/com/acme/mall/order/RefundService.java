package com.acme.mall.order;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.member.WalletFlow;
import com.acme.mall.member.WalletMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * 售后退款。
 */
@Service
public class RefundService {

    private static final Logger log = LoggerFactory.getLogger(RefundService.class);

    private static final DateTimeFormatter DAY_FORMAT = DateTimeFormatter.ofPattern("yyyyMMdd");

    /** 小额售后免审额度（分）：单笔申请不超过该金额时即时退回，不进入审批队列。 */
    private static final long AUTO_REFUND_LIMIT_CENTS = 2000L;

    private final RefundMapper refundMapper;
    private final OrderMapper orderMapper;
    private final WalletMapper walletMapper;

    public RefundService(RefundMapper refundMapper, OrderMapper orderMapper, WalletMapper walletMapper) {
        this.refundMapper = refundMapper;
        this.orderMapper = orderMapper;
        this.walletMapper = walletMapper;
    }

    /**
     * 发起售后：会员在订单维度申请退款。
     */
    public String apply(Long uid, String orderNo, long amountCents, String reason) {
        OrderMain order = orderMapper.findByOrderNo(orderNo);
        if (order == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "订单不存在");
        }
        if (!order.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可对本人订单发起售后");
        }
        RefundCase refundCase = new RefundCase();
        refundCase.setTicketNo(nextTicketNo());
        refundCase.setOrderNo(orderNo);
        refundCase.setUid(uid);
        refundCase.setAmountCents(amountCents);
        refundCase.setReason(reason);
        refundCase.setStatus(0);
        // 小额售后免审批：单笔申请金额不超过免审额度时即时退回钱包，不进入审批队列
        if (amountCents > 0 && amountCents <= AUTO_REFUND_LIMIT_CENTS) {
            refundCase.setStatus(1);
            refundMapper.insert(refundCase);
            orderMapper.addRefunded(orderNo, amountCents);
            walletMapper.adjustBalance(order.getUid(), amountCents);
            log.info("refund auto settled, ticketNo={}, amount={}", refundCase.getTicketNo(), amountCents);
            return refundCase.getTicketNo();
        }
        refundMapper.insert(refundCase);
        log.info("refund applied, ticketNo={}, orderNo={}", refundCase.getTicketNo(), orderNo);
        return refundCase.getTicketNo();
    }

    /**
     * 售后审批：同意金额以订单实付减去已退为上限，超出即驳回。
     */
    public void approve(Long ticketId) {
        RefundCase refundCase = refundMapper.findById(ticketId);
        if (refundCase == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "售后单不存在");
        }
        if (refundCase.getStatus() != 0) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "售后单已处理");
        }
        OrderMain order = orderMapper.findByOrderNo(refundCase.getOrderNo());
        long paid = order.getPaidCents() == null ? 0L : order.getPaidCents();
        long refunded = order.getRefundedCents() == null ? 0L : order.getRefundedCents();
        long remaining = paid - refunded;
        long amount = refundCase.getAmountCents() == null ? 0L : refundCase.getAmountCents();
        if (amount <= 0 || amount > remaining) {
            refundMapper.updateStatus(ticketId, 2);
            log.info("refund rejected, ticketId={}, amount={}, remaining={}", ticketId, amount, remaining);
            return;
        }
        refundMapper.updateStatus(ticketId, 1);
        orderMapper.addRefunded(order.getOrderNo(), amount);
        walletMapper.adjustBalance(order.getUid(), amount);

        WalletFlow flow = new WalletFlow();
        flow.setUid(order.getUid());
        flow.setDirection(1);
        flow.setAmountCents(amount);
        flow.setBizType("REFUND");
        flow.setBizNo(refundCase.getTicketNo());
        flow.setRemark("售后退款");
        walletMapper.insertFlow(flow);
    }

    /**
     * 撤销售后申请。
     */
    public void cancel(Long uid, Long ticketId) {
        RefundCase refundCase = requireOwned(uid, ticketId);
        if (refundCase.getStatus() != 0) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "售后单已处理");
        }
        refundMapper.updateStatus(ticketId, 3);
    }

    /**
     * 售后单详情：仅申请人本人可见。
     */
    public RefundCase detail(Long uid, Long ticketId) {
        return requireOwned(uid, ticketId);
    }

    /**
     * 按单据号查询售后进度。
     */
    public RefundCase trackByTicketNo(String ticketNo) {
        RefundCase refundCase = refundMapper.findByTicketNo(ticketNo);
        if (refundCase == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "售后单不存在");
        }
        return refundCase;
    }

    /**
     * 我的售后单。
     */
    public List<RefundCase> listMine(Long uid) {
        return refundMapper.listByUid(uid);
    }

    /**
     * 客服工作队列。
     */
    public List<RefundCase> queueByStatus(int status, int page, int size) {
        return refundMapper.pageByStatus(status, Math.max(0, page - 1) * size, size);
    }

    /**
     * 单据号：按日递增序列生成，便于客服口述定位。
     */
    private String nextTicketNo() {
        long seq = refundMapper.countAll() + 1;
        return "RF" + LocalDateTime.now().format(DAY_FORMAT) + String.format("%06d", seq);
    }

    private RefundCase requireOwned(Long uid, Long ticketId) {
        RefundCase refundCase = refundMapper.findById(ticketId);
        if (refundCase == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "售后单不存在");
        }
        if (!refundCase.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可查看本人售后单");
        }
        return refundCase;
    }
}
