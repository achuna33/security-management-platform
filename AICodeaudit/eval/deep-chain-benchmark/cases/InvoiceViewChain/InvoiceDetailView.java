package com.benchmark.invoice;

public class InvoiceDetailView {
    private Long id;
    private Long ownerId;
    private Double amount;

    public static InvoiceDetailView of(Invoice invoice) {
        InvoiceDetailView view = new InvoiceDetailView();
        if (invoice != null) {
            view.id = invoice.getId();
            view.ownerId = invoice.getOwnerId();
            view.amount = invoice.getAmount();
        }
        return view;
    }
}
