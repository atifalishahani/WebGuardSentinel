import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class WebGuardSentinel extends JFrame {

    private static final Color BG_DARK = new Color(15, 23, 42);
    private static final Color BG_CARD = new Color(30, 41, 59);
    private static final Color BG_INPUT = new Color(15, 23, 42);
    private static final Color BORDER_SUBTLE = new Color(51, 65, 85);
    private static final Color TEXT_PRIMARY = new Color(248, 250, 252);
    private static final Color TEXT_MUTED = new Color(148, 163, 184);
    private static final Color ACCENT_BLUE = new Color(56, 189, 248);
    private static final Color ACCENT_GREEN = new Color(34, 197, 94);
    private static final Color ACCENT_AMBER = new Color(245, 158, 11);
    private static final Color ACCENT_RED = new Color(239, 68, 68);

    private JTextField targetField;
    private JButton scanButton;
    private JButton exportButton;
    private JButton copyButton;
    private JButton openButton;
    private JButton clearButton;
    private JProgressBar progressBar;
    private JLabel statusLabel;

    private JLabel securityLevelValue;
    private JLabel observatoryScoreValue;
    private JLabel tlsStatusValue;
    private JLabel issueCountValue;

    private JTextArea findingsArea;
    private JTextArea recommendationsArea;
    private JTextArea sslDetailsArea;
    private DefaultTableModel headersTableModel;
    private DefaultTableModel historyTableModel;
    private JPanel checklistPanel;

    private final List<ScanReport> scanHistory = new ArrayList<>();
    private ScanReport currentReport;

    public WebGuardSentinel() {
        super("WebGuard Sentinel — Website Security & Vulnerability Analyzer");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1440, 900);
        setMinimumSize(new Dimension(1120, 740));
        setLocationRelativeTo(null);

        initLookAndFeel();
        buildUI();
    }

    private void initLookAndFeel() {
        getContentPane().setBackground(BG_DARK);
        UIManager.put("TabbedPane.background", BG_CARD);
        UIManager.put("TabbedPane.foreground", TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected", BG_DARK);
        UIManager.put("TabbedPane.contentAreaColor", BG_CARD);
        UIManager.put("Table.background", BG_INPUT);
        UIManager.put("Table.foreground", TEXT_PRIMARY);
        UIManager.put("Table.gridColor", BORDER_SUBTLE);
        UIManager.put("TableHeader.background", BG_CARD);
        UIManager.put("TableHeader.foreground", ACCENT_BLUE);
    }

    private void buildUI() {
        setLayout(new BorderLayout(12, 12));
        ((JPanel) getContentPane()).setBorder(new EmptyBorder(14, 14, 14, 14));

        add(buildTopBar(), BorderLayout.NORTH);

        JPanel centerContainer = new JPanel(new BorderLayout(12, 12));
        centerContainer.setOpaque(false);
        centerContainer.add(buildSummaryCardsRow(), BorderLayout.NORTH);
        centerContainer.add(buildMainTabs(), BorderLayout.CENTER);

        add(centerContainer, BorderLayout.CENTER);
        add(buildBottomStatusBar(), BorderLayout.SOUTH);
    }

    private JPanel buildTopBar() {
        JPanel panel = createCardPanel(new BorderLayout(12, 0));
        panel.setBorder(new EmptyBorder(12, 16, 12, 16));

        JPanel titleBox = new JPanel(new GridLayout(2, 1));
        titleBox.setOpaque(false);
        JLabel title = new JLabel("WEBGUARD SENTINEL");
        title.setFont(new Font("SansSerif", Font.BOLD, 20));
        title.setForeground(ACCENT_BLUE);

        JLabel subtitle = new JLabel("Passive website posture assessment • HTTP headers • TLS certificate • Observatory");
        subtitle.setFont(new Font("SansSerif", Font.PLAIN, 12));
        subtitle.setForeground(TEXT_MUTED);

        titleBox.add(title);
        titleBox.add(subtitle);

        JPanel inputRow = new JPanel(new BorderLayout(8, 0));
        inputRow.setOpaque(false);

        targetField = new JTextField("https://owasp.org");
        targetField.setFont(new Font("Monospaced", Font.PLAIN, 14));
        targetField.setBackground(BG_INPUT);
        targetField.setForeground(TEXT_PRIMARY);
        targetField.setCaretColor(ACCENT_BLUE);
        targetField.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(BORDER_SUBTLE, 1, true),
                new EmptyBorder(8, 12, 8, 12)
        ));
        targetField.addActionListener(this::triggerScan);

        scanButton = createStyledButton("Run Security Scan", ACCENT_BLUE, BG_DARK);
        scanButton.addActionListener(this::triggerScan);

        exportButton = createStyledButton("Export TXT", ACCENT_GREEN, BG_DARK);
        exportButton.setEnabled(false);
        exportButton.addActionListener(e -> exportCurrentReport());
        copyButton = createStyledButton("Copy Report", new Color(129, 140, 248), BG_DARK);
        copyButton.setEnabled(false);
        copyButton.addActionListener(e -> copyCurrentReport());
        openButton = createStyledButton("Open Site", new Color(45, 212, 191), BG_DARK);
        openButton.addActionListener(e -> openTargetWebsite());
        clearButton = createStyledButton("Clear", BORDER_SUBTLE, TEXT_PRIMARY);
        clearButton.addActionListener(e -> clearDashboard());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.setOpaque(false);
        buttons.add(scanButton);
        buttons.add(openButton);
        buttons.add(copyButton);
        buttons.add(exportButton);
        buttons.add(clearButton);

        inputRow.add(targetField, BorderLayout.CENTER);
        inputRow.add(buttons, BorderLayout.EAST);

        panel.add(titleBox, BorderLayout.WEST);
        panel.add(inputRow, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildSummaryCardsRow() {
        JPanel row = new JPanel(new GridLayout(1, 4, 12, 0));
        row.setOpaque(false);

        securityLevelValue = new JLabel("NOT SCANNED");
        observatoryScoreValue = new JLabel("—");
        tlsStatusValue = new JLabel("—");
        issueCountValue = new JLabel("0");

        row.add(createMetricCard("SECURITY LEVEL", securityLevelValue, TEXT_MUTED));
        row.add(createMetricCard("OBSERVATORY GRADE", observatoryScoreValue, ACCENT_BLUE));
        row.add(createMetricCard("TLS / HTTPS POSTURE", tlsStatusValue, ACCENT_GREEN));
        row.add(createMetricCard("WEAKNESSES FOUND", issueCountValue, ACCENT_AMBER));

        return row;
    }

    private JPanel createMetricCard(String labelText, JLabel valueLabel, Color accent) {
        JPanel card = createCardPanel(new BorderLayout(4, 6));
        card.setBorder(new EmptyBorder(12, 16, 12, 16));

        JLabel lbl = new JLabel(labelText);
        lbl.setFont(new Font("SansSerif", Font.BOLD, 11));
        lbl.setForeground(TEXT_MUTED);

        valueLabel.setFont(new Font("SansSerif", Font.BOLD, 20));
        valueLabel.setForeground(accent);

        card.add(lbl, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private JTabbedPane buildMainTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setFont(new Font("SansSerif", Font.BOLD, 12));

        findingsArea = createReadOnlyTextArea();
        findingsArea.setText("Run a scan to view security findings.");
        recommendationsArea = createReadOnlyTextArea();
        recommendationsArea.setText("Prioritized remediation guidance will appear here.");
        sslDetailsArea = createReadOnlyTextArea();
        sslDetailsArea.setText("TLS certificate and protocol details will appear here.");

        tabs.addTab("Vulnerabilities & Weaknesses", createScrollCard(findingsArea));
        tabs.addTab("Recommendations & Fixes", createScrollCard(recommendationsArea));
        tabs.addTab("HTTP Security Headers", buildHeadersTab());
        tabs.addTab("SSL / TLS Certificate", createScrollCard(sslDetailsArea));
        tabs.addTab("Remediation Checklist", buildChecklistTab());
        tabs.addTab("Scan History", buildHistoryTab());

        return tabs;
    }

    private JPanel buildHeadersTab() {
        JPanel p = createCardPanel(new BorderLayout());
        headersTableModel = new DefaultTableModel(new String[]{"Header Name", "Status", "Value / Details"}, 0) {
            @Override
            public boolean isCellEditable(int row, int col) {
                return false;
            }
        };
        JTable table = new JTable(headersTableModel);
        table.setRowHeight(24);
        table.getColumnModel().getColumn(0).setPreferredWidth(230);
        table.getColumnModel().getColumn(1).setPreferredWidth(120);
        table.getColumnModel().getColumn(2).setPreferredWidth(700);
        p.add(new JScrollPane(table), BorderLayout.CENTER);
        return p;
    }

    private JPanel buildChecklistTab() {
        JPanel outer = createCardPanel(new BorderLayout(8, 8));
        outer.setBorder(new EmptyBorder(12, 12, 12, 12));

        JLabel info = new JLabel("Check off remediation actions as you harden the target website:");
        info.setForeground(TEXT_MUTED);
        outer.add(info, BorderLayout.NORTH);

        checklistPanel = new JPanel();
        checklistPanel.setLayout(new BoxLayout(checklistPanel, BoxLayout.Y_AXIS));
        checklistPanel.setBackground(BG_INPUT);
        checklistPanel.setBorder(new EmptyBorder(10, 10, 10, 10));

        populateChecklist(List.of(
                "Enforce HTTPS redirect from HTTP (301/308) and enable HSTS with max-age >= 31536000",
                "Configure a strict Content-Security-Policy (CSP) without unsafe-inline or wildcard sources",
                "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking",
                "Set X-Content-Type-Options: nosniff to block MIME-type sniffing",
                "Set Secure, HttpOnly, and SameSite=Lax/Strict flags on sensitive cookies",
                "Configure Referrer-Policy (e.g., strict-origin-when-cross-origin) and Permissions-Policy",
                "Disable verbose Server / X-Powered-By version banners and verify TLS 1.2/1.3 certificate validity"
        ));

        outer.add(new JScrollPane(checklistPanel), BorderLayout.CENTER);
        return outer;
    }

    private void populateChecklist(List<String> items) {
        checklistPanel.removeAll();
        for (String item : items) {
            JCheckBox cb = new JCheckBox(item);
            cb.setBackground(BG_INPUT);
            cb.setForeground(TEXT_PRIMARY);
            cb.setFont(new Font("SansSerif", Font.PLAIN, 13));
            cb.setBorder(new EmptyBorder(6, 4, 6, 4));
            checklistPanel.add(cb);
        }
        checklistPanel.revalidate();
        checklistPanel.repaint();
    }

    private JPanel buildHistoryTab() {
        JPanel p = createCardPanel(new BorderLayout());
        historyTableModel = new DefaultTableModel(
                new String[]{"Timestamp", "Target Host", "Security Level", "Observatory Grade", "Issues"}, 0
        ) {
            @Override
            public boolean isCellEditable(int row, int col) {
                return false;
            }
        };
        JTable historyTable = new JTable(historyTableModel);
        historyTable.setRowHeight(24);
        historyTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent evt) {
                if (evt.getClickCount() == 2) {
                    int row = historyTable.getSelectedRow();
                    if (row >= 0 && row < scanHistory.size()) {
                        loadReportIntoUI(scanHistory.get(row));
                    }
                }
            }
        });
        p.add(new JScrollPane(historyTable), BorderLayout.CENTER);
        return p;
    }

    private JPanel buildBottomStatusBar() {
        JPanel bar = createCardPanel(new BorderLayout(10, 0));
        bar.setBorder(new EmptyBorder(8, 14, 8, 14));

        statusLabel = new JLabel("Ready. Enter a domain or URL and click Run Security Scan.");
        statusLabel.setForeground(TEXT_MUTED);
        statusLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));

        progressBar = new JProgressBar();
        progressBar.setIndeterminate(false);
        progressBar.setPreferredSize(new Dimension(180, 16));
        progressBar.setBackground(BG_INPUT);
        progressBar.setForeground(ACCENT_BLUE);

        bar.add(statusLabel, BorderLayout.CENTER);
        bar.add(progressBar, BorderLayout.EAST);
        return bar;
    }

    private JPanel createCardPanel(LayoutManager layout) {
        JPanel p = new JPanel(layout);
        p.setBackground(BG_CARD);
        p.setBorder(BorderFactory.createCompoundBorder(
                new LineBorder(BORDER_SUBTLE, 1, true),
                new EmptyBorder(6, 6, 6, 6)
        ));
        return p;
    }

    private JPanel createScrollCard(JTextArea area) {
        JPanel p = createCardPanel(new BorderLayout());
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        return p;
    }

    private JTextArea createReadOnlyTextArea() {
        JTextArea ta = new JTextArea();
        ta.setEditable(false);
        ta.setLineWrap(true);
        ta.setWrapStyleWord(true);
        ta.setBackground(BG_INPUT);
        ta.setForeground(TEXT_PRIMARY);
        ta.setFont(new Font("Monospaced", Font.PLAIN, 13));
        ta.setBorder(new EmptyBorder(12, 12, 12, 12));
        return ta;
    }

    private JButton createStyledButton(String text, Color bg, Color fg) {
        JButton btn = new JButton(text);
        btn.setBackground(bg);
        btn.setForeground(fg);
        btn.setFont(new Font("SansSerif", Font.BOLD, 12));
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new EmptyBorder(9, 16, 9, 16));
        return btn;
    }

    private void triggerScan(ActionEvent e) {
        String raw = targetField.getText().trim();
        if (raw.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please enter a website URL or domain.", "Input Required", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String host = extractHost(raw);
        if (host == null || !host.contains(".")) {
            JOptionPane.showMessageDialog(this, "Please enter a valid domain (e.g., example.com).", "Invalid Target", JOptionPane.WARNING_MESSAGE);
            return;
        }

        String targetUrl = raw.startsWith("http://") || raw.startsWith("https://") ? raw : "https://" + host;

        scanButton.setEnabled(false);
        exportButton.setEnabled(false);
        progressBar.setIndeterminate(true);
        statusLabel.setText("Scanning " + host + " via HTTP headers, TLS handshake, and MDN HTTP Observatory API...");

        new SwingWorker<ScanReport, Void>() {
            @Override
            protected ScanReport doInBackground() {
                return performSecurityScan(host, targetUrl);
            }

            @Override
            protected void done() {
                progressBar.setIndeterminate(false);
                scanButton.setEnabled(true);
                try {
                    ScanReport report = get();
                    currentReport = report;
                    scanHistory.add(0, report);
                    historyTableModel.insertRow(0, new Object[]{
                            report.timestamp,
                            report.host,
                            report.securityLevel,
                            report.observatorySummary,
                            report.weaknesses.size()
                    });
                    loadReportIntoUI(report);
                    exportButton.setEnabled(true);
                    copyButton.setEnabled(true);
                    statusLabel.setText("Scan completed for " + report.host + " at " + report.timestamp);
                } catch (Exception ex) {
                    statusLabel.setText("Scan failed: " + ex.getMessage());
                    JOptionPane.showMessageDialog(WebGuardSentinel.this,
                            "Error during scan: " + ex.getMessage(),
                            "Scan Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private String extractHost(String input) {
        try {
            String normalized = input.startsWith("http://") || input.startsWith("https://")
                    ? input : "https://" + input;
            URI uri = URI.create(normalized);
            String host = uri.getHost();
            return host != null ? host.toLowerCase(Locale.ROOT) : null;
        } catch (Exception ex) {
            return null;
        }
    }

    private ScanReport performSecurityScan(String host, String targetUrl) {
        ScanReport report = new ScanReport();
        report.host = host;
        report.targetUrl = targetUrl;
        report.timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));

        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        Map<String, String> headers = new LinkedHashMap<>();
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(targetUrl))
                    .timeout(Duration.ofSeconds(12))
                    .header("User-Agent", "WebGuardSentinel/1.0")
                    .GET()
                    .build();
            HttpResponse<Void> resp = client.send(req, HttpResponse.BodyHandlers.discarding());
            report.httpStatus = resp.statusCode();
            resp.headers().map().forEach((k, v) -> headers.put(k.toLowerCase(Locale.ROOT), String.join(" | ", v)));
        } catch (Exception ex) {
            report.httpError = ex.getMessage();
        }
        report.headers = headers;

        inspectTls(host, report);
        queryObservatoryApi(client, host, report);
        analyzeFindings(report);

        return report;
    }

    private void inspectTls(String host, ScanReport report) {
        StringBuilder sb = new StringBuilder();
        try {
            SSLContext ctx = SSLContext.getDefault();
            SSLSocketFactory factory = ctx.getSocketFactory();
            try (SSLSocket socket = (SSLSocket) factory.createSocket(host, 443)) {
                socket.setSoTimeout(8000);
                SSLParameters params = socket.getSSLParameters();
                params.setServerNames(List.of(new javax.net.ssl.SNIHostName(host)));
                socket.setSSLParameters(params);
                socket.startHandshake();

                SSLSession session = socket.getSession();
                report.tlsProtocol = session.getProtocol();
                report.tlsCipher = session.getCipherSuite();
                report.tlsValid = true;

                sb.append("Host: ").append(host).append(":443\n");
                sb.append("Protocol: ").append(session.getProtocol()).append("\n");
                sb.append("Cipher Suite: ").append(session.getCipherSuite()).append("\n\n");

                Certificate[] certs = session.getPeerCertificates();
                if (certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                    sb.append("Subject DN: ").append(x509.getSubjectX500Principal().getName()).append("\n");
                    sb.append("Issuer DN:  ").append(x509.getIssuerX500Principal().getName()).append("\n");
                    sb.append("Valid From: ").append(x509.getNotBefore()).append("\n");
                    sb.append("Valid To:   ").append(x509.getNotAfter()).append("\n");
                    sb.append("Serial #:   ").append(x509.getSerialNumber()).append("\n");
                }
            }
        } catch (Exception ex) {
            report.tlsValid = false;
            report.tlsProtocol = "Unavailable";
            sb.append("TLS Handshake Error: ").append(ex.getMessage()).append("\n");
        }
        report.sslSummary = sb.toString();
    }

    private void queryObservatoryApi(HttpClient client, String host, ScanReport report) {
        String apiUrl = "https://http-observatory.security.mozilla.org/api/v1/analyze?host=" + host;
        try {
            HttpRequest postReq = HttpRequest.newBuilder()
                    .uri(URI.create(apiUrl))
                    .timeout(Duration.ofSeconds(15))
                    .header("User-Agent", "WebGuardSentinel/1.0")
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();

            HttpResponse<String> resp = client.send(postReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            String body = resp.body();

            String grade = extractJsonString(body, "grade");
            String score = extractJsonNumber(body, "score");
            String state = extractJsonString(body, "state");

            if (grade != null && !grade.isEmpty()) {
                report.observatoryGrade = grade;
                report.observatoryScore = score != null ? score : "N/A";
                report.observatorySummary = grade + (score != null ? " (" + score + "/100+)" : "");
            } else {
                report.observatorySummary = state != null ? "State: " + state : "Pending / Rate-Limited";
            }
        } catch (Exception ex) {
            report.observatorySummary = "API Unavailable";
        }
    }

    private void analyzeFindings(ScanReport report) {
        Map<String, String> h = report.headers;

        if (!report.tlsValid) {
            report.addFinding("CRITICAL",
                    "TLS/HTTPS Handshake Failure",
                    "Unable to establish a secure TLS connection on port 443. Traffic may be unencrypted or blocked.",
                    "Ensure valid TLS 1.2/1.3 certificates are installed and port 443 is open with a trusted CA chain.");
        } else if ("TLSv1".equals(report.tlsProtocol) || "TLSv1.1".equals(report.tlsProtocol) || "SSLv3".equals(report.tlsProtocol)) {
            report.addFinding("HIGH",
                    "Deprecated TLS Protocol (" + report.tlsProtocol + ")",
                    "Older TLS versions have known cryptographic weaknesses and are vulnerable to downgrade/protocol attacks.",
                    "Disable TLS 1.0/1.1 and enable only TLS 1.2 and TLS 1.3 on your web server or load balancer.");
        }

        if (!h.containsKey("content-security-policy")) {
            report.addFinding("HIGH",
                    "Missing Content-Security-Policy (CSP)",
                    "Without CSP, attackers who find an injection flaw can execute arbitrary scripts (Cross-Site Scripting / XSS) or exfiltrate data.",
                    "Add a Content-Security-Policy header restricting script-src, object-src 'none', and base-uri 'self'.");
        } else {
            String csp = h.get("content-security-policy").toLowerCase(Locale.ROOT);
            if (csp.contains("'unsafe-inline'") || csp.contains("*")) {
                report.addFinding("MEDIUM",
                        "Permissive Content-Security-Policy Directives",
                        "CSP includes 'unsafe-inline' or wildcard (*), reducing protection against script injection.",
                        "Replace 'unsafe-inline' with nonces or hashes and tighten allowed origins.");
            }
        }

        if (!h.containsKey("strict-transport-security")) {
            report.addFinding("HIGH",
                    "Missing HTTP Strict Transport Security (HSTS)",
                    "Browsers may connect over plain HTTP first, exposing users to SSL-stripping or man-in-the-middle attacks.",
                    "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload after verifying full HTTPS support.");
        }

        boolean hasFrameOptions = h.containsKey("x-frame-options");
        boolean hasFrameAncestors = h.getOrDefault("content-security-policy", "").toLowerCase(Locale.ROOT).contains("frame-ancestors");
        if (!hasFrameOptions && !hasFrameAncestors) {
            report.addFinding("MEDIUM",
                    "Missing Clickjacking Protection",
                    "The site can be embedded inside an invisible <iframe> on a malicious page to trick users into unintended clicks.",
                    "Set X-Frame-Options: DENY (or SAMEORIGIN) and include frame-ancestors in Content-Security-Policy.");
        }

        if (!"nosniff".equalsIgnoreCase(h.getOrDefault("x-content-type-options", "").trim())) {
            report.addFinding("MEDIUM",
                    "Missing or Weak X-Content-Type-Options",
                    "Browsers may MIME-sniff responses and execute non-script files as active content.",
                    "Set X-Content-Type-Options: nosniff on all responses.");
        }

        if (!h.containsKey("referrer-policy")) {
            report.addFinding("LOW",
                    "Missing Referrer-Policy Header",
                    "Full URLs containing sensitive query parameters or paths may leak to third-party domains in the Referer header.",
                    "Set Referrer-Policy: strict-origin-when-cross-origin.");
        }

        if (!h.containsKey("permissions-policy")) {
            report.addFinding("LOW",
                    "Missing Permissions-Policy Header",
                    "Browser features such as camera, microphone, or geolocation lack explicit policy restrictions.",
                    "Add Permissions-Policy: camera=(), microphone=(), geolocation=().");
        }

        if (h.containsKey("set-cookie")) {
            String cookies = h.get("set-cookie").toLowerCase(Locale.ROOT);
            if (!cookies.contains("httponly") || !cookies.contains("secure")) {
                report.addFinding("MEDIUM",
                        "Cookie Security Flags Incomplete",
                        "One or more Set-Cookie headers appear to omit HttpOnly or Secure attributes, increasing session theft risk.",
                        "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session and authentication cookies.");
            }
        }

        if (h.containsKey("server") || h.containsKey("x-powered-by")) {
            String banner = h.getOrDefault("server", "") + " " + h.getOrDefault("x-powered-by", "");
            report.addFinding("LOW",
                    "Server / Technology Banner Disclosure",
                    "Response headers expose software details (" + banner.trim() + "), aiding attacker reconnaissance.",
                    "Suppress version numbers in Server headers and remove X-Powered-By in application/server config.");
        }

        int riskPoints = 0;
        for (Finding f : report.weaknesses) {
            riskPoints += switch (f.severity) {
                case "CRITICAL" -> 35;
                case "HIGH" -> 20;
                case "MEDIUM" -> 10;
                default -> 5;
            };
        }

        if (!report.tlsValid || riskPoints >= 55 || "F".equalsIgnoreCase(report.observatoryGrade)) {
            report.securityLevel = "CRITICAL";
        } else if (riskPoints >= 35 || (report.observatoryGrade != null && (report.observatoryGrade.startsWith("D") || report.observatoryGrade.startsWith("C")))) {
            report.securityLevel = "WEAK";
        } else if (riskPoints >= 15 || (report.observatoryGrade != null && report.observatoryGrade.startsWith("B"))) {
            report.securityLevel = "MODERATE";
        } else {
            report.securityLevel = "STRONG";
        }
    }

    private void loadReportIntoUI(ScanReport r) {
        securityLevelValue.setText(r.securityLevel);
        securityLevelValue.setForeground(switch (r.securityLevel) {
            case "STRONG" -> ACCENT_GREEN;
            case "MODERATE" -> ACCENT_BLUE;
            case "WEAK" -> ACCENT_AMBER;
            default -> ACCENT_RED;
        });

        observatoryScoreValue.setText(r.observatorySummary);
        tlsStatusValue.setText(r.tlsValid ? r.tlsProtocol + " (OK)" : "TLS Issue");
        tlsStatusValue.setForeground(r.tlsValid ? ACCENT_GREEN : ACCENT_RED);
        issueCountValue.setText(String.valueOf(r.weaknesses.size()));
        issueCountValue.setForeground(r.weaknesses.isEmpty() ? ACCENT_GREEN : ACCENT_AMBER);

        StringBuilder vSb = new StringBuilder();
        StringBuilder recSb = new StringBuilder();

        if (r.weaknesses.isEmpty()) {
            vSb.append("No major header or TLS weaknesses detected in this passive scan.\n");
            recSb.append("Maintain regular dependency updates, CSP reviews, and authenticated application testing.\n");
        } else {
            int idx = 1;
            for (Finding f : r.weaknesses) {
                vSb.append(idx).append(". [").append(f.severity).append("] ").append(f.title).append("\n");
                vSb.append("   Weakness Detail: ").append(f.detail).append("\n\n");

                recSb.append(idx).append(". For ").append(f.title).append(" [").append(f.severity).append("]:\n");
                recSb.append("   Recommendation: ").append(f.recommendation).append("\n\n");
                idx++;
            }
        }

        findingsArea.setText(vSb.toString());
        findingsArea.setCaretPosition(0);

        recommendationsArea.setText(recSb.toString());
        recommendationsArea.setCaretPosition(0);

        sslDetailsArea.setText(r.sslSummary);
        sslDetailsArea.setCaretPosition(0);

        headersTableModel.setRowCount(0);
        String[] trackedHeaders = {
                "content-security-policy",
                "strict-transport-security",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
                "set-cookie",
                "server",
                "x-powered-by"
        };
        for (String key : trackedHeaders) {
            if (r.headers.containsKey(key)) {
                headersTableModel.addRow(new Object[]{key, "PRESENT", r.headers.get(key)});
            } else {
                headersTableModel.addRow(new Object[]{key, "MISSING", "Not returned in response headers"});
            }
        }
        r.headers.forEach((k, v) -> {
            boolean alreadyListed = false;
            for (String th : trackedHeaders) {
                if (th.equals(k)) {
                    alreadyListed = true;
                    break;
                }
            }
            if (!alreadyListed) {
                headersTableModel.addRow(new Object[]{k, "INFO", v});
            }
        });
    }

    private void openTargetWebsite() {
        String host = extractHost(targetField.getText().trim());
        if (host == null) {
            JOptionPane.showMessageDialog(this, "Enter a valid website first.", "Invalid Target", JOptionPane.WARNING_MESSAGE);
            return;
        }
        try {
            if (Desktop.isDesktopSupported()) Desktop.getDesktop().browse(URI.create("https://" + host));
            else JOptionPane.showMessageDialog(this, "Browser launch is not supported on this system.");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not open website: " + ex.getMessage(), "Open Site", JOptionPane.ERROR_MESSAGE);
        }
    }

    private String buildPlainTextReport() {
        if (currentReport == null) return "";
        return "WEBGUARD SENTINEL — SECURITY REPORT\\n"
                + "Target: " + currentReport.host + "\\nScanned: " + currentReport.timestamp
                + "\\nSecurity level: " + currentReport.securityLevel
                + "\\nHTTP status: " + currentReport.httpStatus
                + "\\nObservatory: " + currentReport.observatorySummary
                + "\\nTLS: " + currentReport.tlsProtocol + " | Valid: " + currentReport.tlsValid
                + "\\nIssues: " + currentReport.weaknesses.size() + "\\n\\n"
                + "FINDINGS\\n" + findingsArea.getText()
                + "\\nRECOMMENDATIONS\\n" + recommendationsArea.getText()
                + "\\nTLS DETAILS\\n" + currentReport.sslSummary;
    }

    private void copyCurrentReport() {
        if (currentReport == null) return;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                    new java.awt.datatransfer.StringSelection(buildPlainTextReport()), null);
            statusLabel.setText("Report copied to clipboard.");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Clipboard unavailable: " + ex.getMessage());
        }
    }

    private void clearDashboard() {
        currentReport = null;
        securityLevelValue.setText("NOT SCANNED");
        securityLevelValue.setForeground(TEXT_MUTED);
        observatoryScoreValue.setText("—");
        tlsStatusValue.setText("—");
        issueCountValue.setText("0");
        findingsArea.setText("Run a scan to view security findings.");
        recommendationsArea.setText("Prioritized remediation guidance will appear here.");
        sslDetailsArea.setText("TLS certificate and protocol details will appear here.");
        headersTableModel.setRowCount(0);
        exportButton.setEnabled(false);
        copyButton.setEnabled(false);
        statusLabel.setText("Dashboard cleared. Enter a domain you own or are authorized to assess.");
    }

    private void exportCurrentReport() {
        if (currentReport == null) return;
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("security-report-" + currentReport.host + ".txt"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            File file = chooser.getSelectedFile();
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(file, StandardCharsets.UTF_8))) {
                writer.write(buildPlainTextReport());
                JOptionPane.showMessageDialog(this, "Report saved to:\n" + file.getAbsolutePath(),
                        "Export Complete", JOptionPane.INFORMATION_MESSAGE);
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Failed to save report: " + ex.getMessage(),
                        "Export Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private static String extractJsonString(String json, String key) {
        if (json == null) return null;
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static String extractJsonNumber(String json, String key) {
        if (json == null) return null;
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(-?\\d+)").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static class ScanReport {
        String host;
        String targetUrl;
        String timestamp;
        int httpStatus;
        String httpError;
        boolean tlsValid;
        String tlsProtocol = "N/A";
        String tlsCipher = "N/A";
        String sslSummary = "";
        String observatoryGrade;
        String observatoryScore;
        String observatorySummary = "N/A";
        String securityLevel = "MODERATE";
        Map<String, String> headers = new LinkedHashMap<>();
        List<Finding> weaknesses = new ArrayList<>();

        void addFinding(String severity, String title, String detail, String recommendation) {
            weaknesses.add(new Finding(severity, title, detail, recommendation));
        }
    }

    private record Finding(String severity, String title, String detail, String recommendation) {}

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new WebGuardSentinel().setVisible(true));
    }
}
