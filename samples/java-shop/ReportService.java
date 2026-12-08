package com.shop.web;

import java.io.IOException;
import java.nio.file.*;

public class ReportService {
    private static final String ROOT = "/srv/reports/";

    public String load(String name) throws IOException {
        Path p = Paths.get(ROOT + name);
        return new String(Files.readAllBytes(p));
    }
}
