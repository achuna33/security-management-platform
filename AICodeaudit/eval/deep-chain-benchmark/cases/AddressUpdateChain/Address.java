package com.benchmark.addressupdate;

public class Address {
    private Long id;
    private Long ownerId;
    private String street;
    public Long getId() { return id; }
    public Long getOwnerId() { return ownerId; }
    public String getStreet() { return street; }
    public void setStreet(String street) { this.street = street; }
}
