// Intentionally vulnerable sample for taintwise tests. Do not deploy.
public class WebActivity {
    void setup(WebView web, HttpServletRequest request) {
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new Bridge(), "bridge");
        logger.info("search for " + request.getParameter("q"));
    }
}
