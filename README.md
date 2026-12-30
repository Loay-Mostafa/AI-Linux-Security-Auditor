# Linux Security Auditor

Run Linux security checks on the local machine or an authorized remote host from a Flask dashboard. The application collects a timestamped text report, summarizes findings with local rules and can email the results. An optional OpenRouter integration supports language-model analysis.

![Audit dashboard](images/dashboard1.png)

## What the audit covers

| Category | Report contents |
|---|---|
| Network | Listening ports and associated service information where available |
| File permissions | Permission checks for selected system files |
| User accounts | Account listings and indicators for manual review |
| Software updates | Available packages reported by APT or YUM |
| Password settings | Shadow file permissions and ownership, password aging settings and possible plaintext credentials in configuration files |

Password checks identify configuration indicators. They do not verify whether a user has chosen a default password.

## How it works

```mermaid
flowchart TD
    A[Flask dashboard] --> B[Local Bash execution]
    A --> C[Remote execution via Paramiko and SSH]
    B --> D[Timestamped audit report]
    C -->|SFTP retrieval| D
    D --> E[AuditAnalyzer]
    E --> F[Local rules]
    E --> G[Optional OpenRouter analysis]
    F --> H[Summary, findings and recommendations]
    G --> H
    H --> I[HTML email or PDF attachment]
```

The remote workflow accepts password authentication or an SSH key path on the Flask host. Paramiko transfers the Bash script, executes it over SSH, retrieves the report and attempts cleanup. Flask keeps the latest report path and analysis in the session for email delivery.

## Setup

Use a Linux environment with Python 3, Bash, sudo and the native libraries required by WeasyPrint. The audit script requires root privileges. The Flask process invokes it through sudo, so the audit must be able to run without an interactive prompt. The same requirement applies to the SSH user for remote checks.

```bash
git clone https://github.com/Loay-Mostafa/AI-Linux-Security-Auditor.git
cd AI-Linux-Security-Auditor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Configuration

- **Local analysis** runs by default. No external model credentials are required.
- **Optional AI analysis** uses the OpenAI Python SDK with the OpenRouter endpoint. The current `app.py` assigns an empty string to `OPENROUTER_API_KEY` before creating the analyzer. To enable this path, remove that assignment in your local copy and provide the environment variable before startup. The configured model identifier is `deepseek/deepseek-prover-v2:free`. Availability has not been verified. Only enable external processing for reports approved for sharing.
- **Email** uses Flask-Mail. Configure the SMTP server, port, transport settings, username, password and default sender in the local application configuration. Keep private values out of version control.

### Run locally

```bash
python app.py
```

Open [the dashboard application](http://localhost:5000) and sign in using the login configuration in `app.py`. The bundled entry point starts the Flask development server in debug mode on all interfaces. Use an isolated development environment.

1. Select **Run New Audit** for the local host or **Remote Audit** to enter connection details for an authorized server.
2. Review the generated report and analysis. The remote form redirects to the dashboard after success.
3. Open the email form, enter the recipient and choose HTML for an inline message or PDF for an attachment.

![Example email report](images/email_report.png)

## Interpreting the dashboard

The overview counters and recent-issue table use fixed demonstration data from `dashboard()`. Use the generated report for findings from a specific run. The local analyzer uses pattern matching. The optional language-model path can return a summary, critical findings and recommendations.

## Source guide

| File | Role |
|---|---|
| [app.py](app.py) | Flask routes, session handling, audit orchestration and email delivery |
| [system_audit.sh](system_audit.sh) | Five check categories and timestamped report generation |
| [remote_audit.py](remote_audit.py) | Paramiko connections, SFTP transfer, execution and cleanup |
| [audit_analyzer.py](audit_analyzer.py) | Local analysis, OpenRouter integration and HTML formatting |
| [templates/](templates/) | Jinja2 pages and JavaScript form handling |
