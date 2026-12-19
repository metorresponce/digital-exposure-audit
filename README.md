> Available languages / Idiomas disponibles: [English](README.md) / [Español](README.ES.md)

# Digital Exposure Audit

A reproducible, non-intrusive laboratory for assessing the public-facing configuration of **one authorized hostname**. It connects applied cybersecurity, technology risk, and verifiable technical evidence without attempting exploitation.

The aim is to document what a specific public endpoint exposes at a given moment, distinguish observed controls from items requiring review, and retain an evidence record that can be inspected later.

## Scope

| Area | Evidence collected |
|---|---|
| DNS | Public IPv4/IPv6 addresses returned by the OS resolver, plus the single address sampled |
| HTTP | Root response status and whether a standard redirect leads to HTTPS |
| TLS | Verification of the sampled certificate and hostname, negotiated protocol and cipher, certificate expiration |
| HTTPS headers | Observations on HSTS, CSP, MIME sniffing protection, framing controls, Referrer-Policy and Permissions-Policy |
| Evidence | UTC observation time, structured JSON, Markdown, SHA-256 integrity manifest |

This tool uses only the Python standard library at runtime. It does not crawl content, follow redirects, enumerate subdomains, scan additional ports, test credentials, or collect response bodies.

## Run locally

Requires **Python 3.10+**.

```bash
git clone https://github.com/metorresponce/digital-exposure-audit.git
cd digital-exposure-audit
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell (instead):
# .\.venv\Scripts\Activate.ps1
python -m pip install .
digital-exposure-audit --help
```

Only run the audit against a hostname you control or have permission to assess. For an authorized domain, substitute your actual hostname for the example:

```bash
digital-exposure-audit YOUR_AUTHORIZED_HOSTNAME --authorized --output-dir audit-output
```

Use a hostname without a scheme, path, port or credentials. The program resolves the hostname first, blocks non-public addresses and contacts only one resolved public address on TCP ports 80 and 443. Normal certificate verification and SNI are retained. The `--timeout` option bounds individual socket operations (1–15 seconds); DNS resolution is handled by the OS.

The CLI supports running from the checked-out source without installing a package:

```bash
# Linux / macOS
PYTHONPATH=src python -m digital_exposure_audit --help
# Windows PowerShell
$env:PYTHONPATH = "src"
python -m digital_exposure_audit --help
```

## Evidence output

Each execution creates a new, uniquely named directory:

- `audit.json` — machine-readable observations and contextual findings.
- `audit.md` — human-readable report.
- `SHA256SUMS` — SHA-256 digests of both report files.

On systems with the GNU utility, run `sha256sum -c SHA256SUMS` from the generated directory to check the files. In PowerShell, compare the values from `Get-FileHash audit.json, audit.md -Algorithm SHA256` with the manifest.

See the [synthetic example report](examples/audit.example.md) and its [JSON counterpart](examples/audit.example.json). These are illustrative fixtures, not a live audit; their results do not describe an actual site.

Status categories:

- **observed** — the specified behavior or control was seen.
- **review** — the observed configuration warrants contextual examination.
- **unavailable** — an observation could not be made.
- **not_assessed** — a prerequisite was not met or the check was outside its context.

## Reproducibility and tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

On PowerShell, set `$env:PYTHONPATH = "src"` first.

The [GitHub Actions workflow](.github/workflows/ci.yml) runs offline unit tests across Python 3.10–3.13 without contacting external audit targets. Tests cover input validation, public-IP restrictions, redirect redaction, TLS verification behavior, the request budget and evidence integrity.

## Interpretation and limitations

- DNS is a resolver snapshot, not an authoritative inventory. Only one public address is sampled; CDN edges and configurations can differ.
- Redirects are recorded but are never followed. Header checks apply only to successful HTTPS root responses.
- A present security header does not prove a robust policy. Missing headers are contextual review prompts, not confirmed vulnerabilities or risk rankings.
- TLS verification is limited to the sampled connection; no protocol or cipher enumeration is performed.
- Report digests can detect file changes relative to the manifest. They are not digital signatures, proof of authorship, trusted timestamps, or a full chain of custody.
- No claims of regulatory compliance, penetration-test coverage, or security certification are made.

## Author

**Mariano Enrique Torres Ponce** — Technology Risk & Applied Cybersecurity  
[Professional profile](https://www.metorresponce.com/) · [Riesgo Tecnológico](https://www.riesgotecnologico.com/) · [Academic Research Archive](https://github.com/metorresponce/academic-impact)

This repository is a technical demonstration independent of production environments.
