# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Supported |
| `< 1.0` | Unsupported |

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue.

- **Primary (preferred):** [GitHub Security Advisories](https://github.com/gwaydust/promptguardlocal-cli/security/advisories/new)
- **Alternative email:** `chi.w.chan@waisway.com`

### Expected Response Timeline

- **Acknowledgment:** Within 48 hours (2 business days).
- **Triage & remediation plan:** Within 7 days, with coordinated disclosure once a fix is ready.

### What to Include in a Report

To help us reproduce and resolve the issue quickly, please include:

- The `promptguardlocal` version, Node.js version, OS, and mode (`CLI` or `stdio` MCP server).
- Clear reproduction steps and a minimal **synthetic** sample file or payload.
- **Do not include real confidential documents, private resumes, or real PII.** Always use a minimal synthetic reproducer.
- Expected vs. actual output/exit code and the security impact (for example, scanner bypass on a supported hiding vector, parser DoS/resource exhaustion, path traversal, or unexpected write/network side effects).

## Out of Scope

- **Third-party API-level firewalls and unrelated `promptguard*` packages:** `promptguardlocal` is an offline inbound document and agent-skill inspector built by Waisway and is not affiliated with `promptguard.co` or any other "PromptGuard" product or hosted LLM API firewall.
- **Visual / OCR pixel-level PDF attacks:** The zero-dependency CLI inspects text, Unicode, HTML/CSS, DOCX XML, and PDF stream heuristics. Pixel-level luminance rendering attacks are outside the CLI's scope and are addressed separately by the browser AI X-Ray app.
- **Reports containing real confidential documents or third-party PII.**
