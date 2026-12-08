package com.shop.web;

import java.io.*;
import javax.servlet.http.*;

public class ReportServlet extends HttpServlet {
    private final ReportService service = new ReportService();

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String report = request.getParameter("report");
        String body = service.load(report);
        response.getWriter().write(body);
    }
}
