<div align="center">

<img src="assets/mint-logo.svg" width="84" alt="MINT">

# MINT

Standalone MCP Governance Gateway

[한국어](README.md) · English

![Version](https://img.shields.io/badge/version-1.2.0-1f4287)
![MCP](https://img.shields.io/badge/MCP-2025--11--25-1f4287)
![Docker](https://img.shields.io/badge/install-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-1f4287)

</div>

MINT Standalone is a governance gateway that manages the MCP servers used by a company's AI agents, from onboarding to disposal.
It scans the MCP servers employees request and deploys approved servers to AI agent settings on employee PCs. The gateway evaluates tool calls against the organization's security policies before execution and records the decisions.

Every decision and record carries the number and title of the security policy behind it.
Because MINT keeps a ledger of which policies each feature fulfils, security teams can tell which of the organization's 90 policies the product enforces on its own and which need measures outside the product.
For each MCP server, a checklist and a score show how the applicable policies are being met.

MINT supports the Claude Code, Codex, GitHub Copilot, OpenCode, Cursor and Grok Build AI clients; models such as DeepSeek can be chosen inside these clients.

## Architecture

```mermaid
flowchart LR
    Employee["Employee and AI client"] --> Kit["MINT kit on employee PC"]
    Employee -->|Requests and call history| HTTPS
    Admin["Administrator"] -->|Review and operations| HTTPS
    Kit -->|MCP calls and device status| HTTPS

    subgraph MINT["MINT Standalone · Docker Compose"]
        HTTPS["Caddy · HTTPS entry point"]
        Console["Web console · sign-in · device API"]
        Gateway["MCP gateway · pre- and post-call enforcement"]
        Intake["Intake checks · supply-chain worker"]
        Policy["OPA · execution policy"]
        Privacy["Presidio · personal data inspection"]
        Store["PostgreSQL · approvals · audit records"]

        HTTPS --> Console
        HTTPS --> Gateway
        Console -->|Requests and approval records| Store
        Intake <-->|Pending requests and findings| Store
        Console -->|Apply approval| Gateway
        Gateway -->|Execution decision| Policy
        Gateway --> Privacy
        Gateway --> Store
    end

    Gateway -->|Allowed remote call| Remote["Remote MCP server"]
    Gateway -.->|Managed execution request| Kit
    Kit -->|Approved local execution| Local["Local MCP server"]
```

Administrator approval connects the gateway's registration and policy state to the employee PC's allowlist. Operators can merge their own rules with the shipped policy or replace the execution policy. See [Organization execution policy](policy/ORGANIZATION.md) for validation and rollout.

## Contents

- [Architecture](#architecture)
- [Key features](#key-features)
- [Supported environments](#supported-environments)
- [Getting started](#getting-started)
- [Operations](#operations)
- [Before you adopt MINT](#before-you-adopt-mint)
- [Documentation](#documentation)
- [License](#license)

## Key features

MINT follows an MCP server through its life: onboarding request, verification, approval and deployment, call decisions, records, and termination and disposal.

### 1. Onboarding request and verification

Employees enter the MCP server address and their purpose in the console. They can also submit a request from their PC with `mint request`.
For a remote MCP server, MINT collects the tools it offers and its terms of use. For an MCP server installed from source, it scans the supply chain of a pinned commit.

| Check | What it does |
| --- | --- |
| Supply chain scan | Syft (components), Trivy (vulnerabilities), Semgrep (code patterns), Gitleaks (secrets) |
| Package reputation and malware check | GuardDog malware detection, OSV malicious package records, deps.dev reputation (first release, deprecation, attestations, OpenSSF Scorecard) |
| Supplier reputation | Checks the official MCP registry listing and publisher, the TLS certificate, the domain registration date and the GitHub publisher, and rates the supplier high, medium, low or unknown |
| Onboarding checklist | Shows, for each organization policy that applies to the request, whether it is met, needs review or is not met |

With provisional approval on, a request that passes every check opens before an administrator approves it, and the administrator reviews it afterwards. For a remote MCP, the requested read tools open for the requester alone when the supplier reputation is high, the tool descriptions have no findings, the data class is public or internal and the risk tier is medium or lower. For a source or package MCP, the source is approved when the scans found nothing High or above, no known malicious package and a high package reputation. Provisional approval closes after three days unless an administrator approves it formally or withdraws it first.

### 2. Approval and deployment

In intake review, the administrator checks the scan results and approves or rejects the request once. Approval triggers registration and delivery to employee PCs and allows the server's tools by default. Administrators can then block individual tools and manage the audience and expiry. When a department is the audience, joiners, leavers and suspended accounts are reflected automatically.

Approved MCP servers reach the managed settings of Claude Code and Codex CLI through the MINT kit installed on employee PCs.
The kit configures the AI client connection, and the gateway holds the credentials needed to use remote MCP servers.
The kit runs approved local MCP servers on the employee PC and blocks local MCP servers that were not approved.

### 3. Call decisions and response protection

Before a tool call that passes through the gateway runs, MINT checks the user, the tool's action (read, write, or delete/send/execute), the input, organization policies and usage consent, and decides `Allow`, `Alert`, `Restricted run`, `Pending approval` or `Block`.
A call pending approval waits up to two minutes for an administrator; if approved in that time, it goes through every check again and runs in place. Otherwise it returns its approval request number, and the same request sent again after approval runs.

When the tool definitions of a remote MCP server change materially from what was approved, the affected tools are blocked until an administrator reviews the new definitions and re-approves them tool by tool.
Personal or secret information found in a response is masked before it is returned, and responses that cannot be returned safely are withheld.

### 4. Records and policy basis

Every decision and result is appended to the audit ledger in order. The ledger blocks ordinary edits and deletion, and changes to it can be detected.
A call's detail view opens with the organization policies behind the decision and the enforcement rule that applied; selecting a policy number shows the policy's content, rationale and code.

<p align="center">
  <img src="assets/screenshots/call-detail-light.jpg" alt="Call detail with the policy basis at the top" width="62%">
</p>

Alerts gather in Home › To do and in the Alerts tab of Calls & audit, and are delivered to the configured recipient.
When the recipient is a Slack incoming webhook, MINT also sends review requests for onboarding requests, call approvals and definition changes.
Decision, approval and alert events go to your SIEM in OCSF 1.4 format, with optional pseudonymization of user and device identifiers.

### 5. Policy coverage and checklists

Policy › Coverage shows how the organization's 90 security policies split into those the product enforces automatically (48), those it checks and records (3), and those that also need measures outside the product (39), and calculates coverage for standards such as the OWASP MCP Top 10, ISMS-P and the MCP specification.

<p align="center">
  <img src="assets/screenshots/policy-coverage-light.jpg" alt="Policy coverage" width="90%">
</p>

The MCP server list shows each server's policy score and risk level, and the policy checklist in the server detail shows the status of each policy and its daily trend.

<p align="center">
  <img src="assets/screenshots/servers-light.jpg" alt="MCP server list with policy scores" width="90%">
</p>

### 6. Termination and disposal

To end the use of an MCP server, the administrator blocks its calls from the Termination & disposal tab of MCP servers and reviews the credentials and settings to revoke.
After the revocation and evidence collection, the administrator records the termination result, and the disposed server stays on a signed disposal list.

The console screens are shown in [Screen tour](docs/user-guide/screenshots.md).

## Supported environments

| AI client | Approved MCP servers delivered through | Other MCP servers |
| --- | --- | --- |
| Claude Code | Managed settings | Blocked by managed settings |
| Codex (CLI, desktop app) | Managed settings | Blocked by managed settings |
| GitHub Copilot (Copilot CLI, VS Code) | The kit's relay in the user settings `~/.copilot/mcp-config.json` | Blocked by the allow list in Copilot's managed settings |
| OpenCode | System settings (`/etc/opencode`, `%ProgramData%\opencode`) | Blocked by the tool patterns in the system settings |
| Cursor, Grok Build | The kit's relay in the user settings `~/.cursor/mcp.json` (Grok Build reads this file too) | Detected and alerted as unregistered MCP; blocking is set in the team management of Cursor or Grok Build |
| Claude desktop app | Not provided | On Windows, local MCP servers added directly and desktop extensions are blocked |

GitHub Copilot, OpenCode, Cursor and Grok Build work on Windows and Linux PCs installed in simple mode, with the new kit version. These clients cannot renew the gateway token themselves, so a local relay the kit places on the PC (`mcp-bridge`) adds the device token and forwards their calls to the gateway.
Models such as DeepSeek and Grok are chosen inside these clients. The model proxy for isolated account mode PCs also allows `api.deepseek.com`, `x.ai`, `grok.com` and the model hosts of GitHub Copilot, OpenCode and Cursor.

| Employee PC OS | Installation | Support |
| --- | --- | --- |
| Windows 11 (x64) | Run the installer, approve User Account Control (UAC) once | Supported |
| Linux (Ubuntu 20.04 or later, x86-64, Python 3.8 or later) | Run the executable, enter the administrator password once | Supported |
| macOS | Run one command, enter the administrator password once | In testing |

| Gateway host | Requirement |
| --- | --- |
| OS | Linux x86_64 |
| Software | Docker Engine 24 or later, Docker Compose v2, git, openssl, python3 |
| Docker | MINT needs its own Docker environment. Do not share it with MCP runtimes of other services. |
| Recommended | 4 vCPU, 16 GB memory, 40 GB disk |
| Network | One internal IPv4 address reachable from employee PCs, and internet access for installation and onboarding scans |
| Ports | 443 (console, MCP connections, sign-in), 3128 (model API connections of AI coding agents) |

## Getting started

For setup through the first tool call, see [Quick start in Korean](docs/QUICKSTART.md).

### 1. Install the gateway

Run the following on the Linux host that will act as the gateway.

```bash
git clone --branch v1.2.0 https://github.com/Team-AGI/mint.git
cd mint/deploy
./install.sh --bind 'IPv4 address of the installation host'
```

Installation creates the required settings and keys, and saves the root certificate for console access to `deploy/ca/root.crt`.
For options such as a domain name or a public certificate, see [Gateway installation and operations](deploy/README.md).

### 2. Open the console

1. Register the root certificate `deploy/ca/root.crt` on the administrator PC. Before registering it, obtain the fingerprint in `deploy/ca/root.sha256` through a separate channel and check that it matches.
2. Open `https://<internal IPv4>/` in a browser and sign in as `root`.
3. The initial password is in `deploy/initial-admin-password`. Change it right after signing in, from Change password at the top of the console.
4. In User, add the administrator accounts that will share approvals and the employee accounts.

### 3. Connect employee PCs

Employees sign in to the console, download the installer for their OS from PC connection setup, run it and sign in with their MINT account.
The gateway address and certificate are built into the installer. Claude Code or Codex CLI and a model account are prepared separately, and employees sign in to MINT and to the model separately.

| OS | Installer | How to run |
| --- | --- | --- |
| Windows | `mcp-managed-setup-windows.exe` | Run it and approve User Account Control once. If an "Unknown publisher" warning appears, choose to run it once more. |
| Linux | `mcp-managed-setup-linux` | Paste the command shown in the console into a terminal and enter the administrator password once. |
| macOS | `mcp-connect-macos.command` | Run the command shown in the console in a terminal and enter the administrator password once. Run it within 5 minutes of downloading; if it has expired or fails, download a new file from the console. |

Windows and Linux install in simple mode by default, and the PC can be used as soon as the installation check passes, depending on organization settings.
For stronger control, choose isolated account mode in PC connection setup. PCs installed in isolated account mode, and macOS PCs, can be used after an administrator activates them from Home › To do or Endpoint.
Employees use the `mint` command in a terminal to check their connection, approved MCP servers and their own call records, and to request new MCP servers. Common commands are in [Quick use](docs/user-guide/quick-use.md).

## Operations

Administrators handle most operations in the web console. The console menu is grouped into Home, Record, MCP, People & endpoints, Control and Manage.

| Task | Console menu |
| --- | --- |
| To-do items (onboarding requests, call approvals, definition changes, sign-up requests, alerts) and status | Home |
| Search calls, review alerts, export audit evidence and OCSF events | Record › Calls & audit |
| Review and approve onboarding requests, review provisional approvals | MCP › Intake review |
| Per-server audience and tools, policy checklist, definition change review, emergency stop, termination and disposal | MCP › MCP servers |
| Add accounts, suspend use, set gateway-only use without the kit | People & endpoints › User |
| Activate or isolate employee PCs and check their status | People & endpoints › Endpoint |
| Policy content, rationale and code, coverage, exceptions, adjustable values | Control › Policy |
| Unregistered MCP, built-in features and connectors, stored credentials | Control › Connection control |
| Enforcement mode, provisional approval, alert recipients, retention, system status, SSO | Manage › Settings |

Employees use My MCP for requests and usage consent, My calls for their own call records, and PC connection setup for installers.

Gateway status, backup and restore, upgrades and the LiteLLM integration are handled with `deploy/mint.sh` on the gateway host.
If the console is unreachable, run `./mint.sh status` and `./mint.sh logs gateway` in `deploy/`, and reset the administrator password with `./mint.sh set-password root`.
The full command list is in [Gateway installation and operations](deploy/README.md).

New installations use the shipped execution policy. Select `overlay` to merge changes to rules or data, or `replace` to load an organization policy. Run `./policy.sh check` to validate and `./policy.sh apply` to deploy. Select `default` to return to the shipped policy. [Organization execution policy](policy/ORGANIZATION.md)

## Before you adopt MINT

| Item | Details |
| --- | --- |
| Scope | MINT governs calls that pass through the gateway. PCs without the kit, unmanaged accounts and built-in AI service connectors are shown in the console with their control status; actual control also depends on PC, network and AI service settings. |
| Policy coverage | 39 of the 90 organization policies also need measures outside the product (training, contracts, network settings and so on). Policy › Coverage lists what each policy needs. |
| Simple mode | Installed in the employee's own account for ease of use, but it does not stop other programs on the PC from connecting out without the gateway. If there is no EDR or DLP on PCs, isolated account mode is recommended. |
| Gateway only | Employees set to use the gateway without the kit do not get kit controls such as blocking unregistered MCP servers and managed settings. The console shows which controls are missing. |
| Approvals | A new installation sets `ROOT_SOLO_APPROVAL=1` in `deploy/.env`, allowing root to approve its own requests with a separate mark in the audit ledger. Set it to `0` to require an independent approver. |
| Call approvals | A call that needs administrator approval is kept open for 120 seconds by default (`APPROVAL_HOLD_SECONDS`) and runs in place once approved. If an MCP client has a shorter tool timeout, set a shorter value, or 0 to get the approval request number at once. |
| Tracing | Trace data is a temporary record for performance and troubleshooting and is cleared when the gateway restarts. The audit ledger is the official record. |
| Termination results | Termination results are judged from the evidence collected and submitted. MINT does not directly verify that the MCP service provider has actually revoked credentials. |

## Documentation

| Document | Contents |
| --- | --- |
| [Quick start in Korean](docs/QUICKSTART.md) | Installation, onboarding, first tool call, policy changes, backup and restore |
| [User guide](docs/user-guide/README.md) | Getting started, how to use each feature, and troubleshooting for employees and administrators |
| [Quick use](docs/user-guide/quick-use.md) | Checking, requesting and downloading sources with the `mint` command on employee PCs |
| [Printable user manual](docs/user-guide/mint-user-manual.pdf) | Korean installation and operations manual |
| [Screen tour](docs/user-guide/screenshots.md) | Console screens |
| [Gateway installation and operations](deploy/README.md) | Installation options, console certificate, operating commands, backup and upgrade |
| [Employee PC kit](endpoint-agent/README.md) | Installation and removal by OS, and the `mint` command |
| [LiteLLM integration](addons/litellm/README.md) | How organizations that use LiteLLM connect it |
| [Security policies](policy/README.md) | The security policies and policy code included in MINT |
| [Organization execution policy](policy/ORGANIZATION.md) | Shipped policy, partial customization and replacement |
| [AI agent skills](skills/README.md) | Skills that support policy authoring and MCP onboarding |
| [Changelog](CHANGELOG.md) | Changes by version |
| [Versions and tags](docs/RELEASING.md) | How product versions and documentation history are kept apart |

The MCP specification is available at [modelcontextprotocol.io](https://modelcontextprotocol.io).

## License

MINT is provided under the [MIT License](LICENSE). Anyone may use, copy, modify and distribute it; the software is provided as is, without warranty or liability of any kind.
Third-party components included in MINT (OPA, Presidio, Caddy, Gitea, Jaeger, PostgreSQL, Syft, Trivy, Semgrep, Gitleaks, GuardDog and others) follow their own licenses.
