<p align="center"><img src="docs/assets/logo.png" alt="STRX EYE" width="300"></p>

<p align="center">
  <a href="https://github.com/8BMW/StrxEye/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/8BMW/StrxEye?label=release"></a>
  <a href="https://github.com/8BMW/StrxEye/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/8BMW/StrxEye/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

# STRX EYE

STRX EYE is a desktop app for open-source intelligence (OSINT) and threat analysis.
It brings public records, threat reports and the evidence behind them into one place.

Say an IP address shows up in an alert. You can see which sources flagged it,
check when they reported it and open the original response before you write your report.

**Windows, Linux and macOS** · **44 public sources** · **39 work without an API key**

[Download the latest release](https://github.com/8BMW/StrxEye/releases/latest) · [Quick start](#quick-start) · [Screenshots](#screenshots) · [Report an issue](https://github.com/8BMW/StrxEye/issues)

<p align="center">
  <img src="docs/media/demo.gif" alt="A case in STRX EYE, from the first IP alert to the graph and final report" width="900">
  <br>
  <sub>See how a case moves from an IP alert to a finished report. <a href="docs/media/demo.mp4">Watch the 40-second demo</a>.</sub>
</p>

## Contents

[Installation](#installation) · [Quick start](#quick-start) · [Features](#features) · [Screenshots](#screenshots) · [Sources](#sources) · [Command line](#command-line) · [Data storage](#where-data-is-stored) · [Limitations](#limitations) · [Development](#development)

## Installation

Choose the file for your system on the [releases page](https://github.com/8BMW/StrxEye/releases/latest).
The desktop builds include the engine. You only need Python if you install the package yourself.

| System | What to download | How to open it |
| --- | --- | --- |
| Windows 10 or 11 | `STRX-EYE-Setup-<version>.exe` or the portable ZIP | Run the installer for your account, or extract the ZIP and open `STRX EYE.exe`. The installer can add `strxeye` to your PATH. |
| Linux | Linux `.tar.gz` | Extract the archive and run `STRX EYE/STRX EYE`. The app opens in your default browser. |
| macOS | macOS `.tar.gz` | Extract the archive and open `STRX EYE/STRX EYE`. |

On Linux and macOS, the command-line tool is in `STRX EYE/strxeye`.

> [!NOTE]
> The builds are unsigned. Windows SmartScreen or macOS Gatekeeper may show a warning.
> Each release includes `SHA256SUMS.txt` so you can check the file you downloaded.

<details>
<summary>Check your download</summary>

Save `SHA256SUMS.txt` in the same folder as your download. On Linux, run this from that folder.

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

On Windows, replace the example filename with yours and compare the result with the entry in `SHA256SUMS.txt`.

```powershell
Get-FileHash .\STRX-EYE-Setup-1.0.0.exe -Algorithm SHA256
```

If the checksums differ, stop and download the file again from the release page.

</details>

<details>
<summary>Install with Python 3.12 or later</summary>

This example installs version 1.0.0. For a newer version, use the wheel URL from that release.

```bash
pip install "strxeye[desktop] @ https://github.com/8BMW/StrxEye/releases/download/v1.0.0/strxeye-1.0.0-py3-none-any.whl"
strxeye-desktop
```

</details>

On Windows, STRX EYE checks GitHub for updates when it starts. Go to **Settings → Updates**
to install a new version or turn off automatic checks. The app checks the installer’s SHA-256
against the release checksum before it runs.

## Quick start

You can try your first case without an account or an API key.

1. Choose **New investigation**, give the case a name and record what you have permission to check.
2. Open **Collect**, enter `example.com` and keep the default passive settings.
3. Check the results as they come in. If a source fails, the app shows the reason.
4. Open **Graph** and select a connection to see where it came from. Open **Evidence** to read the original response.
5. Go to **Report** and export an HTML copy of the case.

You can also start with an IP address, an autonomous system number (ASN), a file hash,
a company name or a malware family. See [Sources](#sources) for the inputs each collector accepts.

To follow changes over time, open **Monitoring** in the **Collect** tab. You’ll find new changes under **Alerts**.

## Features

### Check the evidence

Each finding includes its source, the collection method, the time in UTC and a confidence level.
You can open the original response and check its SHA-256 hash. Search works across all your cases,
including the raw responses.

The graph uses dashed lines for connections the app suggests. Select one to see the reason.
For example, two domains can share an IP address because they use the same hosting provider.
That alone tells you very little about who runs them.

<details>
<summary>How STRX EYE weighs a connection</summary>

A shared analytics account, a self-hosted nameserver or a matching registrant organization can
suggest a common operator. A shared IP address or certificate only suggests shared infrastructure.

The graph filters out common sources of misleading links, including large hosting providers,
CDNs, shared certificates, public DNS providers and registration privacy services. It explains
which links it left out and why. The formula for combining independent signals is `1 − ∏(1 − w)`.

</details>

### Review a case

| View | What you can do |
| --- | --- |
| **Threats** | Review block list matches, OTX mentions and VirusTotal detections. Documented rules determine severity. |
| **Graph** | Filter by type, collapse groups or follow the shortest path between two items. Save the graph as PNG, SVG or JSON. |
| **Timeline** | See when a domain was registered, a certificate was valid or a threat report appeared. You can also review DNS history and archived pages. |
| **Malware** | Read Malpedia profiles, check aliases and references, and see which source connected a malware family to a finding. |
| **Report** | Export HTML, JSON, CSV or STIX 2.1. Reports label observations, suggested links and rule-based findings separately. |

You can print an HTML report to PDF or import a STIX bundle into tools such as OpenCTI or MISP.

### Track changes

Schedule checks every few hours, daily or weekly. Alerts cover changes to DNS and mail records,
certificates, subdomains, block lists, reported ports, registration and routing data.

STRX EYE compares a result only if the same source returned data for the same item in both runs.
If a source goes offline, you’ll see a collection error instead of a change alert.

Keep the app open for scheduled checks, or use Task Scheduler or cron to run `strxeye monitor run`.

### Privacy and security

Case data stays in a local SQLite database. STRX EYE has no telemetry and requires no account.
The app still sends queries to the sources you select. Collection is passive by default.
Direct HTTP and TLS checks require your permission for that run. STRX EYE does not scan ports.

The operating system’s keychain stores API keys. The local engine listens only on the loopback
interface and uses a new token each time it starts. Direct checks block private and internal
addresses. See [SECURITY.md](SECURITY.md) for details.

## Screenshots

These examples come from STRX EYE 1.0.0. The data reflects what the sources reported when the screenshots were taken.

**Desktop overview**

The Windows app shows four investigations and their status.

<img src="docs/media/desktop-window.png" alt="STRX EYE desktop window on Windows showing the overview of four investigations" width="900">

**Investigation graph**

The highlighted path connects python.org to its content delivery network. The panel on the right shows the evidence for the selected item.

<img src="docs/media/graph.png" alt="Investigation graph with clusters and a highlighted shortest path" width="900">

<details>
<summary>Threats and malware profiles</summary>

Feodo Tracker flagged two IP addresses in this case. The Threats view labels possible vulnerabilities as unverified.

<img src="docs/media/threats.png" alt="Threats view with high-severity block-list hits" width="900">

The Malware view shows the Emotet and QakBot profiles and the sources behind each connection.

<img src="docs/media/malware.png" alt="Malware view with Emotet and QakBot profiles and linked C2 IPs" width="900">

</details>

<details>
<summary>Evidence, timeline, reports, monitoring and settings</summary>

<table>
  <tr>
    <td><img src="docs/media/entities.png" alt="Entity list and detail panel"></td>
    <td><img src="docs/media/evidence.png" alt="Raw evidence viewer with SHA-256"></td>
  </tr>
  <tr>
    <td><img src="docs/media/threat-entity.png" alt="Detail of a botnet C2 IP with BGP and OTX observations"></td>
    <td><img src="docs/media/timeline.png" alt="Timeline from 1995 registration to current passive DNS"></td>
  </tr>
  <tr>
    <td><img src="docs/media/search.png" alt="Search across investigations"></td>
    <td><img src="docs/media/collect.png" alt="Collection run with per-collector status"></td>
  </tr>
  <tr>
    <td><img src="docs/media/report.png" alt="HTML report preview"></td>
    <td><img src="docs/media/overview.png" alt="Overview of investigations"></td>
  </tr>
  <tr>
    <td><img src="docs/media/monitor.png" alt="Monitoring watches on the Collect tab"></td>
    <td><img src="docs/media/collectors.png" alt="Collector list with filter"></td>
  </tr>
  <tr>
    <td><img src="docs/media/alerts.png" alt="Alerts page with watched targets"></td>
    <td><img src="docs/media/plugins.png" alt="Plugins page"></td>
  </tr>
  <tr>
    <td><img src="docs/media/graph-light.png" alt="Botnet case graph in the light theme with the Emotet node selected"></td>
    <td><img src="docs/media/settings-light.png" alt="Settings in the light theme"></td>
  </tr>
</table>

</details>

## Sources

STRX EYE uses 26 collectors to check 44 public sources. The collectors run in parallel.
Each has its own timeout, retry settings and rate limits. You can cancel a run at any time.

**API keys**

You can use 39 sources without a key. VirusTotal, AbuseIPDB and the abuse.ch services in the table
require keys. One abuse.ch key covers ThreatFox, URLhaus and MalwareBazaar. An OTX key raises the request limit.
Add keys under **Settings → API keys** or use `strxeye keys set abusech` for abuse.ch.

| Collector | Accepts | Collects | Sources | Key |
|---|---|---|---|---|
| `dns` | domain | A, AAAA, CNAME, MX, NS, TXT/SPF, SOA, CAA, DMARC | your resolver | – |
| `mailsec` | domain | MTA-STS, TLS-RPT, BIMI, DKIM keys for common selectors | your resolver | – |
| `rdap` | domain, IP, ASN | registrar, dates, status, DNSSEC; network owner; AS holder | IANA + registry/RIR | – |
| `crtsh` | domain | certificates and subdomains from CT logs | crt.sh | – |
| `certspotter` | domain | unexpired certificates and subdomains | Cert Spotter | – |
| `passive_dns` | domain, IP | historical resolutions with first/last seen | mnemonic PassiveDNS | – |
| `hackertarget` | domain, IP | subdomains with IPs; other domains on an IP | HackerTarget | – |
| `urlscan` | domain, IP | recent public scans: pages, servers, titles | urlscan.io | – |
| `reverse_dns` | IP | PTR records | your resolver | – |
| `asn` | IP, ASN | announcing AS, BGP prefix, AS name | Team Cymru | – |
| `ripestat` | IP, ASN | routing, RPKI validity, abuse contact, geolocation estimate | RIPEstat | – |
| `peeringdb` | ASN | network type, website, policy | PeeringDB | – |
| `robtex` | IP | passive DNS and BGP route | Robtex | – |
| `internetdb` | IP | open ports, hostnames, software, CVE guesses with KEV and EPSS | Shodan InternetDB, CISA KEV, FIRST EPSS | – |
| `greynoise` | IP | internet scanner or known benign service | GreyNoise Community | – |
| `threatfeeds` | IP, domain | 13 lists, matched locally: Spamhaus DROP, Feodo Tracker, FireHOL L1, ET compromised, Binary Defense, IPsum, CINS Army, blocklist.de, GreenSnow, DShield, Tor exits, Phishing Army, OpenPhish | list downloads | – |
| `dnsbl` | IP | Spamhaus ZEN, SpamCop, Barracuda, DroneBL, PSBL, s5h | your resolver | – |
| `otx` | domain, IP, hash | community threat reports, malware families | AlienVault OTX | optional |
| `virustotal` | domain, IP, hash | engine verdicts, reputation, threat label | VirusTotal | required |
| `abusech` | IP, domain, hash, malware | IOCs, malware URLs, samples; a family's C2 infrastructure | ThreatFox, URLhaus, MalwareBazaar | required |
| `abuseipdb` | IP | abuse reports and confidence score | AbuseIPDB | required |
| `malpedia` | malware | aliases, description, threat-actor attribution | Malpedia | – |
| `gleif` | organisation | legal entities, jurisdiction, status, parent | GLEIF | – |
| `wayback` | domain, URL | first/latest capture, one per year | Internet Archive | – |
| `http` *(direct)* | domain, URL | status, redirects, security headers, cookie flags, technologies, tracking IDs, robots.txt | the target | – |
| `tls` *(direct)* | domain, URL | served certificate, protocol, validation; SSLBL check | the target, abuse.ch SSLBL | – |

**How lookups work**

- STRX EYE downloads full block lists and checks them locally. DNS block list queries go through your DNS resolver.
- When you expand a domain’s IP addresses, the app also checks ownership, routing, block lists and public port records.
- The Malware view uses Malpedia profiles. With an abuse.ch key, it can also show links reported by ThreatFox.
- STRX EYE checks possible CVEs against CISA’s Known Exploited Vulnerabilities catalog and shows EPSS scores. These matches still need verification.

**Personal data**

STRX EYE does not search for people, phone numbers, personal email addresses or social media profiles.
Company searches use GLEIF and keep only organization records. The app discards personal RDAP contact details and HTTP cookie values.

## Command line

```bash
strxeye domain example.com --expand        # look up a domain and its IPs
strxeye ip 1.1.1.1
strxeye hash 44d88612fea8a8f36de82e1278abb02f
strxeye org "Cloudflare"
strxeye malware Emotet                     # Malpedia profile (+ ThreatFox infrastructure with a key)

strxeye investigate create "Alert 4512" -d "Outbound beacon from host WS-114"
strxeye investigate run 3fa2 185.220.101.4  # IDs can be shortened
strxeye investigate threats 3fa2
strxeye investigate malware 3fa2
strxeye monitor add 3fa2 example.com --every 24h
strxeye monitor run                          # run due watches (for Task Scheduler / cron)
strxeye alerts
strxeye plugins new my_source                # scaffold a plugin package
strxeye investigate timeline 3fa2
strxeye graph path 3fa2 example.com AS13335
strxeye search 185.220.101                  # across all investigations
strxeye report 3fa2 --format stix -o case.stix.json
```

Use `--json` with any data command. Run `strxeye --help` for the full list of commands.

| Exit code | Meaning |
| --- | --- |
| `0` | The command succeeded, even if it found no results. |
| `1` | Some collectors failed. |
| `2` | The input was invalid. |
| `3` | All collectors failed. |
| `4` | The requested item was not found. |

## Where data is stored

| | Windows | Linux | macOS |
|---|---|---|---|
| Config | `%LOCALAPPDATA%\strxeye\config.toml` | `~/.config/strxeye/` | `~/Library/Application Support/strxeye/` |
| Database, feed cache, logs | `%LOCALAPPDATA%\strxeye\` | `~/.local/share/strxeye/` | `~/Library/Application Support/strxeye/` |

Set `STRXEYE_HOME` to use a separate folder for each project. When you delete a case,
STRX EYE uses SQLite’s `secure_delete` and compacts the database. Backups and synced copies may still contain the case.

## Limitations

A search can come back empty even when a record exists. Check the source status and the date of each result before drawing conclusions.

| Source | What to keep in mind |
| --- | --- |
| crt.sh | If you get an HTTP 502 error, try again later. Cert Spotter can still show unexpired certificates. |
| mnemonic Passive DNS | Coverage varies. A query returns up to 200 records. |
| InternetDB | Records can be weeks old. CVE matches come from software versions and carry low confidence. |
| OTX | Anyone in the community can submit a report. Check the original evidence. For allow-listed items, the app counts pulses without importing them. |
| VirusTotal | The collector waits when it reaches the free key limit of four requests per minute. |
| HackerTarget and GreyNoise | HackerTarget’s free tier allows 50 queries a day. GreyNoise Community supports IPv4 and has daily limits. The app reports quota errors. |
| DNS block lists | Some providers, including Spamhaus, reject queries from large public resolvers. The app reports these refusals as errors. |
| Malpedia | Claims about who was behind an attack are assessments based on published research. |
| GLEIF | Several companies can share a name. Check the registry details before choosing a match. |

The app does not yet support shared workspaces, direct uploads to TAXII servers or direct PDF export.

## Development

```bash
pip install -e ".[dev,desktop]"
pytest                 # unit tests, no network
pytest -m live         # checks against the real public sources
ruff check src tests

cd apps/desktop
npm ci && npm test && npm run typecheck
npm run bundle         # build the UI into the Python package
```

To build a collector, run `strxeye plugins new NAME`. This creates a sample package and a test.
The app only loads a plugin after you approve that specific version in the desktop app or CLI.

[Architecture](docs/architecture.md) · [Plugins](docs/plugins.md) · [Building a release](docs/releasing.md) · [Contributing](CONTRIBUTING.md)

## Responsible use

Use STRX EYE for security research, incident response, journalism and authorized assessments.
Only run direct checks on systems you have permission to contact. Follow each source’s terms of use.

## Feedback

If you ran into a problem, [open an issue](https://github.com/8BMW/StrxEye/issues) with your operating system,
app version and what you expected to happen. Leave out API keys and private case data.
For security issues, follow the [security policy](SECURITY.md).

If you found STRX EYE useful, consider giving it a star on GitHub.

## License

STRX EYE is available under the [MIT License](LICENSE).
