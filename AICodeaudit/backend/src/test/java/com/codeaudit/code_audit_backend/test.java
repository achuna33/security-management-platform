package com.codeaudit.code_audit_backend;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

public class test {

    @Test
    public  void test() {
        List<String> list = new ArrayList<>();
        list.add("A");
        list.add("B");
        list.add("C");

        Iterator<String> iterator = list.iterator();
        if (iterator.hasNext()) {
            String current = iterator.next();
            while (iterator.hasNext()) {
                String next = iterator.next();
                System.out.println("当前元素：" + current + "，下一个元素：" + next);
                current = next; // 把下一个元素设为当前元素，继续循环
            }
        }
    }
}
