package com.shop.web;

import java.io.*;
import java.sql.*;
import javax.servlet.http.*;
import org.apache.commons.text.StringEscapeUtils;

public class SearchServlet extends HttpServlet {
    private Connection conn;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM products WHERE name LIKE '%" + q + "%'");
        PrintWriter out = response.getWriter();
        out.println("<h2>Results for " + q + "</h2>");
        while (rs.next()) {
            out.println(rs.getString("name"));
        }
    }

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM products WHERE name LIKE ?");
        ps.setString(1, "%" + q + "%");
        ResultSet rs = ps.executeQuery();
        PrintWriter out = response.getWriter();
        out.println("<h2>Results for " + StringEscapeUtils.escapeHtml4(q) + "</h2>");
    }
}
