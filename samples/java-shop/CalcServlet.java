package com.shop.web;

import javax.script.*;
import javax.servlet.http.*;

public class CalcServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        String expr = request.getParameter("expr");
        Object result = engine.eval(expr);
        response.getWriter().println(String.valueOf(result));
    }
}
