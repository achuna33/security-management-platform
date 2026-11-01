package com.benchmark.balancetransfer;

import org.springframework.stereotype.Service;

@Service
public class TransferService {

    private final AccountDao accountDao;

    public TransferService(AccountDao accountDao) {
        this.accountDao = accountDao;
    }

    // check-then-act 无锁：并发双扣/双入（竞态条件）
    public String transfer(Long fromId, Long toId, Double amount) {
        Double balance = accountDao.getBalance(fromId);
        if (balance >= amount) {
            accountDao.deduct(fromId, amount);
            accountDao.credit(toId, amount);
            return "{\"ok\": true}";
        }
        return "{\"ok\": false, \"reason\": \"insufficient\"}";
    }
}
