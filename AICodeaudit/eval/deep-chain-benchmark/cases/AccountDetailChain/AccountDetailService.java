package com.benchmark.accountdetail;

import org.springframework.stereotype.Service;

@Service
public class AccountDetailService {

    private final AccountRepository accountRepository;

    public AccountDetailService(AccountRepository accountRepository) {
        this.accountRepository = accountRepository;
    }

    public String loadAccountDetail(Long userId) {
        Account account = accountRepository.findById(userId);
        return "{\"email\":\"" + account.getEmail() + "\",\"balance\":\"" + account.getBalance() + "\"}";
    }
}
