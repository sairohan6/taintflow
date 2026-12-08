package com.shop.web;

import java.io.*;
import javax.servlet.http.*;

public class PingServlet extends HttpServlet {

    // Admin tool: check that a supplier host is reachable.
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String host = req.getParameter("host");
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);
        resp.getWriter().println("started");
    }

    // Same tool, but only plain host names are accepted.
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String host = req.getParameter("host");
        if (!host.matches("[a-zA-Z0-9.-]{1,64}")) {
            resp.sendError(400);
            return;
        }
        Runtime.getRuntime().exec(new String[] {"ping", "-c", "1", host});
    }
}
