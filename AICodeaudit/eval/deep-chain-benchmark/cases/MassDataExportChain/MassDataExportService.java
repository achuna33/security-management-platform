package com.benchmark.massdata;

import org.springframework.stereotype.Service;
import java.util.ArrayList;
import java.util.List;

@Service
public class MassDataExportService {

    public List<String> dumpAllAccountNames() {
        List<String> names = new ArrayList<String>();
        names.add("account-table-full-dump");
        return names;
    }
}
