package com.benchmark.contactguard;

public class Contact {
    private Long id;
    private Long ownerId;
    private String value;
    public Long getId() { return id; }
    public Long getOwnerId() { return ownerId; }
    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; }
}
