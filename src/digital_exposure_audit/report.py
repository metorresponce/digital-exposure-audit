"""Generate structured and human-readable evidence without retaining response bodies."""
import hashlib
import json
from pathlib import Path
from uuid import uuid4


def json_text(result: dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def md_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def markdown_text(result: dict) -> str:
    lines = [
        "# Digital exposure audit", "",
        f"- **Hostname:** `{result['hostname']}`",
        f"- **Observed (UTC):** {result['observed_at_utc']}",
        f"- **Tool version:** {result['tool_version']}",
        f"- **Sampled address:** {result['dns'].get('sampled_address', 'Not available')}",
        "",
        "## Checks", "",
        "| Control | Status | Evidence / interpretation |",
        "|---|---|---|",
    ]
    for finding in result["findings"]:
        lines.append("| " + " | ".join(md_cell(finding[k]) for k in ("control", "status", "explanation")) + " |")
    lines += ["", "## Captured observations", "", "```json",
              json.dumps({k: result[k] for k in ("scope", "dns", "http", "https")},
                         indent=2, ensure_ascii=False, sort_keys=True), "```", "",
              "## Limitations", ""]
    lines += [f"- {text}" for text in result["limitations"]]
    return "\n".join(lines) + "\n"


def write_reports(result: dict, output_dir: Path) -> Path:
    stamp = result["observed_at_utc"].replace("+00:00", "").replace(":", "").split(".")[0] + "Z"
    # Unique directory prevents accidentally replacing an earlier evidence record.
    target = output_dir / f"{result['hostname'][:100]}-{stamp}-{uuid4().hex[:8]}"
    target.mkdir(parents=True, exist_ok=False)
    contents = {"audit.json": json_text(result), "audit.md": markdown_text(result)}
    digests = []
    for name, value in contents.items():
        data = value.encode("utf-8")
        (target / name).write_bytes(data)
        digests.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
    (target / "SHA256SUMS").write_text("\n".join(digests) + "\n", encoding="utf-8")
    return target
