package com.acme.mall.member;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 结算银行卡维护。
 */
@Service
public class BankCardService {

    private final BankCardMapper bankCardMapper;

    public BankCardService(BankCardMapper bankCardMapper) {
        this.bankCardMapper = bankCardMapper;
    }

    /**
     * 卡片列表。
     */
    public List<BankCard> list(Long uid) {
        return bankCardMapper.listActiveByUid(uid);
    }

    /**
     * 绑定新卡。
     */
    public void bind(Long uid, String cardNoTail, String bankCode, String holderName) {
        BankCard card = new BankCard();
        card.setUid(uid);
        card.setCardNoTail(cardNoTail);
        card.setBankCode(bankCode);
        card.setHolderName(holderName);
        card.setIsDefault(0);
        card.setDeleted(0);
        bankCardMapper.insert(card);
    }

    /**
     * 解绑：解绑后卡片不再出现在列表中。
     */
    public void unbind(Long uid, Long cardId) {
        BankCard card = bankCardMapper.findById(cardId);
        if (card == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "卡片不存在");
        }
        if (!card.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "不能操作他人的卡片");
        }
        bankCardMapper.markDeleted(cardId);
        if (card.getIsDefault() != null && card.getIsDefault() == 1) {
            bankCardMapper.clearDefault(uid);
        }
    }

    /**
     * 设为默认结算卡。
     */
    public void setDefault(Long uid, Long cardId) {
        BankCard card = bankCardMapper.findById(cardId);
        if (card == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "卡片不存在");
        }
        if (!card.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "不能操作他人的卡片");
        }
        bankCardMapper.clearDefault(uid);
        bankCardMapper.markDefault(cardId);
    }
}
