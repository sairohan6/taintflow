package com.shop.web;

import java.io.*;
import javax.servlet.http.*;
import org.apache.commons.io.FilenameUtils;

public class FileServlet extends HttpServlet {
    private static final String BASE_DIR = "/var/shop/uploads/";

    // Download a product manual. The file name comes straight from the query string.
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        File target = new File(BASE_DIR + name);
        try (FileInputStream in = new FileInputStream(target)) {
            in.transferTo(response.getOutputStream());
        }
    }

    // Size lookup. Directory components are stripped before the file is touched.
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String raw = request.getParameter("name");
        String safeName = FilenameUtils.getName(raw);
        File target = new File(BASE_DIR, safeName);
        response.getWriter().println("size=" + target.length());
    }
}
