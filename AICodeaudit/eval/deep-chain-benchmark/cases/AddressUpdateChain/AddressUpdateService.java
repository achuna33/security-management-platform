package com.benchmark.addressupdate;

import org.springframework.stereotype.Service;

@Service
public class AddressUpdateService {

    private final AddressRepository addressRepository;

    public AddressUpdateService(AddressRepository addressRepository) {
        this.addressRepository = addressRepository;
    }

    public String updateAddress(Long addressId, String newAddress) {
        // 按 addressId 直取后直接更新——不校验该地址是否属于当前会话用户
        Address address = addressRepository.findById(addressId);
        address.setStreet(newAddress);
        addressRepository.save(address);
        return "{\"updated\": true}";
    }
}
