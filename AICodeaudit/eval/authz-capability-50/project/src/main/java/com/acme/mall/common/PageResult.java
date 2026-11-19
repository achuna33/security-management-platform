package com.acme.mall.common;

import java.util.List;

/**
 * 分页结果包装。
 */
public class PageResult<T> {

    private long total;
    private int page;
    private int size;
    private List<T> items;

    public PageResult() {
    }

    public PageResult(long total, int page, int size, List<T> items) {
        this.total = total;
        this.page = page;
        this.size = size;
        this.items = items;
    }

    public static <T> PageResult<T> of(List<T> items, long total, int page, int size) {
        return new PageResult<T>(total, page, size, items);
    }

    public long getTotal() {
        return total;
    }

    public void setTotal(long total) {
        this.total = total;
    }

    public int getPage() {
        return page;
    }

    public void setPage(int page) {
        this.page = page;
    }

    public int getSize() {
        return size;
    }

    public void setSize(int size) {
        this.size = size;
    }

    public List<T> getItems() {
        return items;
    }

    public void setItems(List<T> items) {
        this.items = items;
    }
}
