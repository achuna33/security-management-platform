package com.benchmark.balancetransfer;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/transfer")
public class TransferController {

    private final TransferService transferService;

    public TransferController(TransferService transferService) {
        this.transferService = transferService;
    }

    @PostMapping("/execute")
    public String execute(@RequestBody TransferRequest request) {
        return transferService.transfer(request.getFromId(), request.getToId(), request.getAmount());
    }
}
