# WebGuard Sentinel — v2.0

A Java Swing desktop application for **passive website security posture assessment**.

## Highlights
- Dark dashboard with four live summary cards.
- HTTP response-header collection and selected security-header checks.
- TLS handshake inspection (protocol, cipher suite, peer certificate metadata).
- Optional Mozilla HTTP Observatory grade lookup.
- Severity-labelled findings with explanations and remediation guidance.
- Header inventory, TLS detail, remediation checklist, and in-session scan history.
- Export report as UTF-8 TXT, copy report to clipboard, open target in browser, and clear dashboard.

## Requirements
- JDK 17 or newer (compiled successfully with JDK 21).
- Internet access for target checks and the optional Observatory request.
- A graphical desktop environment.

## Run on Windows
1. Extract the ZIP.
2. Open the `WebGuardSentinel` folder.
3. Double-click `run.bat`.
4. If Windows blocks the script, open Command Prompt in this folder and run `run.bat`.

## Run on Linux / macOS
```bash
chmod +x run.sh
./run.sh
```

## How to use
1. Enter a domain (for example `example.com`) or a full website URL.
2. Only scan websites you own or are explicitly authorized to assess.
3. Select **Run Security Scan** and wait for completion.
4. Review the summary cards and tabs: Findings, Recommendations, HTTP Headers, TLS Certificate, Remediation Checklist, and Scan History.
5. Use **Copy Report** or **Export TXT** to save/share the current report.

## Project structure
```
WebGuardSentinel/
├── src/
│   └── WebGuardSentinel.java
├── docs/
│   ├── WebGuard_Sentinel_SRS_v2.docx
│   └── WebGuard_Sentinel_Presentation_v2.pptx
├── run.bat
├── run.sh
└── README.md
```

## Architecture at a glance
`Swing UI → SwingWorker → HTTP collector + TLS inspector + optional Observatory client → rule-based analyzer → ScanReport → dashboard / report export`

## Important scope and limitations
- This is a passive, unauthenticated, point-in-time configuration review. It does not exploit vulnerabilities or perform penetration testing.
- The overall security label is a simple project heuristic, not a certification or proof that a website is safe.
- A failed TLS connection may reflect connectivity, server policy, or network restrictions; it is not by itself proof of insecure content delivery.
- The Observatory service can be unavailable or rate-limited. Local HTTP/TLS checks are still useful without its grade.
- Cookie attribute detection is intentionally simplified.
- Scan history exists only for the current application session.

## Academic demonstration
Suggested sequence: launch → enter an authorized domain → run scan → explain one finding → show its remediation → inspect TLS/header tabs → export report.

## Safety
Use this application only for websites you own or have clear permission to assess. The application is designed for passive checks and should not be represented as a full security audit.
