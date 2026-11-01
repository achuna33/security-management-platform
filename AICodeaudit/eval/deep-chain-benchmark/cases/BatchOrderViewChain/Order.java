package com.benchmark.batchorder;

public class Order {
    private Long id;
    private Long ownerId;
    private Double amount;
    public Long getOwnerId() { return ownerId; }
    public Double getAmount() { return amount; }
    public String summary() { return "order:" + id + " amount:" + amount; }
}
