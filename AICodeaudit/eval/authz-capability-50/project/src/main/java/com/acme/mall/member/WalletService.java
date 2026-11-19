package com.acme.mall.member;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 钱包余额与账单。
 */
@Service
public class WalletService {

    private static final Logger log = LoggerFactory.getLogger(WalletService.class);

    private final WalletMapper walletMapper;

    public WalletService(WalletMapper walletMapper) {
        this.walletMapper = walletMapper;
    }

    /**
     * 资产概览。
     */
    public AssetSummary summary(Long uid) {
        WalletAccount account = walletMapper.findAccount(uid);
        AssetSummary summary = new AssetSummary();
        if (account != null) {
            summary.setBalanceCents(account.getBalanceCents());
            summary.setPendingInCents(account.getPendingInCents());
        } else {
            summary.setBalanceCents(0L);
            summary.setPendingInCents(0L);
        }
        summary.setFlowCount(walletMapper.countFlows(uid));
        return summary;
    }

    /**
     * 账单流水。
     */
    public List<WalletFlow> statements(Long uid, int page, int size) {
        int offset = Math.max(0, page - 1) * size;
        return walletMapper.listFlows(uid, offset, size);
    }

    /**
     * 站内转账：早期对账页面按 GET 对接，链接可直接下发。
     */
    public void transfer(Long fromUid, Long toUid, long amountCents) {
        if (amountCents <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "转账金额必须大于零");
        }
        if (fromUid.equals(toUid)) {
            throw new BizException(ErrorCode.PARAM_INVALID, "不能向本人转账");
        }
        walletMapper.adjustBalance(fromUid, -amountCents);
        walletMapper.adjustBalance(toUid, amountCents);

        WalletFlow out = new WalletFlow();
        out.setUid(fromUid);
        out.setDirection(-1);
        out.setAmountCents(amountCents);
        out.setBizType("TRANSFER_OUT");
        out.setBizNo("TF" + System.currentTimeMillis());
        out.setRemark("站内转账");
        walletMapper.insertFlow(out);

        WalletFlow in = new WalletFlow();
        in.setUid(toUid);
        in.setDirection(1);
        in.setAmountCents(amountCents);
        in.setBizType("TRANSFER_IN");
        in.setBizNo(out.getBizNo());
        in.setRemark("站内转账");
        walletMapper.insertFlow(in);

        log.info("wallet transfer finished, from={}, to={}, cents={}", fromUid, toUid, amountCents);
    }

    /**
     * 余额调整：客服补偿与差错处理使用。
     */
    public void adjust(Long targetUid, long amountCents, String reason) {
        if (amountCents == 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "调整金额不能为零");
        }
        if (reason == null || reason.isEmpty()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "请填写调整原因");
        }
        walletMapper.adjustBalance(targetUid, amountCents);

        WalletFlow flow = new WalletFlow();
        flow.setUid(targetUid);
        flow.setDirection(amountCents > 0 ? 1 : -1);
        flow.setAmountCents(Math.abs(amountCents));
        flow.setBizType("MANUAL_ADJUST");
        flow.setBizNo("ADJ" + System.currentTimeMillis());
        flow.setRemark(reason);
        walletMapper.insertFlow(flow);

        log.info("wallet manual adjust, targetUid={}, cents={}, reason={}", targetUid, amountCents, reason);
    }

    public static class AssetSummary {

        private Long balanceCents;
        private Long pendingInCents;
        private int flowCount;

        public Long getBalanceCents() {
            return balanceCents;
        }

        public void setBalanceCents(Long balanceCents) {
            this.balanceCents = balanceCents;
        }

        public Long getPendingInCents() {
            return pendingInCents;
        }

        public void setPendingInCents(Long pendingInCents) {
            this.pendingInCents = pendingInCents;
        }

        public int getFlowCount() {
            return flowCount;
        }

        public void setFlowCount(int flowCount) {
            this.flowCount = flowCount;
        }
    }
}
