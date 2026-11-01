package com.benchmark.addressupdate;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/addresses")
public class AddressController {

    private final AddressUpdateService addressUpdateService;

    public AddressController(AddressUpdateService addressUpdateService) {
        this.addressUpdateService = addressUpdateService;
    }

    @PostMapping("/update")
    public String update(@RequestBody AddressUpdateRequest request) {
        return addressUpdateService.updateAddress(request.getAddressId(), request.getNewAddress());
    }
}
