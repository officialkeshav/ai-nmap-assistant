# AI Nmap Assistant

An authorization-gated Python wrapper for safe, AI-assisted Nmap inventory.
It turns a plain-language objective into a reviewed scan profile, previews the
exact command, saves Nmap XML output, and creates a readable inventory summary.

> Use only on systems you own or have explicit written authorization to assess.

## What it does

- Accepts one hostname or IP address at a time.
- Requires an explicit `--authorized` acknowledgement.
- Defaults to a command preview; scanning requires a separate `--execute` flag.
- Chooses from three low-impact, reviewed profiles: `inventory`, `web`, and `tls`.
- Optionally uses an OpenAI model to select an approved profile or add defensive triage.
- Parses Nmap XML and produces a local, readable service inventory.

## Safety boundaries

This is deliberately **not** a free-form Nmap command generator. The AI can
only select an allowlisted profile and cannot inject flags. The tool rejects
ranges, CIDRs, wildcards, multiple targets, and shell syntax. It excludes
brute force, exploitation, denial of service, evasion, arbitrary NSE scripts,
OS detection, and UDP scanning.

## Prerequisites

- Python 3.10 or later
- [Nmap](https://nmap.org/download) on your PATH (needed only to execute a scan)
- Optional: an OpenAI API key for `--ai`

Install the optional SDK:

```powershell
python -m pip install -r requirements.txt
```

For the current PowerShell session, enable the optional AI path:

```powershell
$env:OPENAI_API_KEY = "your_api_key_here"
# Optional model override; defaults to gpt-6.3-astra
$env:AI_NMAP_MODEL = "gpt-6.3-astra"
```

## Use

First preview a plan for a system you own or are explicitly authorized to
assess:

```powershell
python ai_nmap_assistant.py plan --target app.example.internal --objective "inventory the public web service" --authorized --ai
```

`scan` is also a preview until you add `--execute`:

```powershell
python ai_nmap_assistant.py scan --target app.example.internal --objective "inspect TLS configuration" --authorized
python ai_nmap_assistant.py scan --target app.example.internal --objective "inspect TLS configuration" --authorized --execute
```

The scan writes XML to `scan-results/`. Summarize it:

```powershell
python ai_nmap_assistant.py analyze --xml .\scan-results\nmap-app.example.internal-20261213-120000.xml
python ai_nmap_assistant.py analyze --xml .\scan-results\nmap-app.example.internal-20261213-120000.xml --ai
```

The AI option degrades safely: if the API key, SDK, or service is unavailable,
planning falls back to deterministic keyword selection and analysis still
produces a local summary.

## How it works

```text
Objective + authorized target
        ↓
Approved profile selection (local rules or optional AI)
        ↓
Previewed Nmap command
        ↓
Explicit --execute confirmation
        ↓
Nmap XML result → local inventory report → optional defensive AI triage
```

## Approved profiles

| Profile | Purpose | Nmap behavior |
|---|---|---|
| `inventory` | General service inventory | Version-light detection on the 100 most common TCP ports |
| `web` | Web-service identification | Common web ports with HTTP title/header and certificate metadata |
| `tls` | TLS posture inventory | Common TLS ports with certificate and cipher metadata |

Treat service banners as inventory data, not evidence that a host is vulnerable.
Confirm results with the service owner and vendor security guidance.

