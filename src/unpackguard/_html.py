"""Standalone Material 3 reports. Only static code goes into style and script blocks."""

from collections import Counter
from collections.abc import Sequence
from html import escape

from .ctf import Artifact, CtfReport
from .models import AuditReport, Finding, Severity
from .rules import RULES

_STYLE = """
:root {
  color-scheme: light;
  --md-sys-color-surface: light-dark(#fef7ff, #141218);
  --md-sys-color-surface-container-lowest: light-dark(#ffffff, #0f0d13);
  --md-sys-color-surface-container-low: light-dark(#f7f2fa, #1d1b20);
  --md-sys-color-surface-container: light-dark(#f3edf7, #211f26);
  --md-sys-color-surface-container-high: light-dark(#ece6f0, #2b2930);
  --md-sys-color-surface-container-highest: light-dark(#e6e0e9, #36343b);
  --md-sys-color-on-surface: light-dark(#1d1b20, #e6e0e9);
  --md-sys-color-on-surface-variant: light-dark(#49454f, #cac4d0);
  --md-sys-color-primary: light-dark(#6750a4, #d0bcff);
  --md-sys-color-on-primary: light-dark(#ffffff, #381e72);
  --md-sys-color-primary-container: light-dark(#eaddff, #4f378b);
  --md-sys-color-on-primary-container: light-dark(#21005d, #eaddff);
  --md-sys-color-secondary-container: light-dark(#e8def8, #4a4458);
  --md-sys-color-on-secondary-container: light-dark(#1d192b, #e8def8);
  --md-sys-color-error: light-dark(#b3261e, #f2b8b5);
  --md-sys-color-error-container: light-dark(#f9dedc, #8c1d18);
  --md-sys-color-on-error-container: light-dark(#410e0b, #f9dedc);
  --md-sys-color-outline: light-dark(#79747e, #938f99);
  --md-sys-color-outline-variant: light-dark(#cac4d0, #49454f);
}
@media (prefers-color-scheme: dark) { :root { color-scheme: dark } }
* { box-sizing: border-box }
body {
  margin: 0; background: var(--md-sys-color-surface); color: var(--md-sys-color-on-surface);
  font: 400 14px/20px Roboto, system-ui, sans-serif; overflow-wrap: anywhere;
}
header { background: var(--md-sys-color-surface-container) }
.bar, main { max-width: 1088px; padding: 0 20px; margin: auto }
.bar, .chips, .tags { display: flex; align-items: center; gap: 8px }
.bar { height: 64px; font-size: 22px; gap: 12px }
svg { width: 28px; fill: var(--md-sys-color-primary) }
h1 { font: 400 32px/40px system-ui; margin: 32px 0 20px }
.summary { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px }
.kpi {
  background: var(--md-sys-color-surface-container-high); padding: 16px 20px;
  border-radius: 16px; font-weight: 500;
}
.kpi strong { display: block; margin-top: 8px; font: 400 32px/40px system-ui }
.kpi:first-child, .accent {
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
}
.alert {
  background: var(--md-sys-color-error-container); color: var(--md-sys-color-on-error-container);
}
.chips, .tags { flex-wrap: wrap }
.chips { margin: 24px 0 16px }
button {
  background: transparent; color: var(--md-sys-color-on-surface-variant);
  border: 1px solid var(--md-sys-color-outline); border-radius: 8px;
  padding: 0 16px; height: 32px; cursor: pointer; font: 500 14px/20px system-ui;
}
#theme {
  margin-left: auto; color: var(--md-sys-color-primary); border: none;
  background: var(--md-sys-color-surface-container-highest); height: 40px; border-radius: 20px;
}
.chips [aria-pressed=true] {
  background: var(--md-sys-color-secondary-container); border-color: transparent;
  color: var(--md-sys-color-on-secondary-container);
}
.chips [aria-pressed=true]::before { content: "✓"; margin-right: 8px }
button:hover { box-shadow: inset 0 0 0 50px color-mix(in srgb, currentColor 8%, transparent) }
button:focus-visible { outline: 3px solid var(--md-sys-color-primary); outline-offset: 2px }
section {
  background: var(--md-sys-color-surface-container-low); margin-bottom: 24px;
  border: 1px solid var(--md-sys-color-outline-variant); border-radius: 16px; overflow: hidden;
}
h2 { font: 500 16px/24px system-ui; padding: 16px 20px 0; margin: 0 }
.meta, .empty { color: var(--md-sys-color-on-surface-variant); margin: 6px 20px 16px }
article {
  padding: 20px; background: var(--md-sys-color-surface-container-lowest);
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
.badge {
  display: inline-block; border-radius: 8px; padding: 2px 10px; margin-right: 4px;
  font: 500 12px/20px system-ui; vertical-align: middle;
}
.rule { border: 1px solid var(--md-sys-color-outline-variant) }
[data-group=critical] .alert { border: 1px solid var(--md-sys-color-error) }
p { margin: 10px 0 0 }
code, bdi { white-space: pre-wrap }
code { font-size: 14px }
.hint { color: var(--md-sys-color-primary) }
.flag { padding: 10px 14px; border-radius: 12px }
@media (max-width: 640px) {
  .summary { grid-template-columns: repeat(2, 1fr) }
  .bar, main { padding: 0 12px }
  .bar { font-size: 18px; gap: 6px }
}
"""

_SCRIPT = """
const theme = document.querySelector('#theme');
const systemTheme = matchMedia('(prefers-color-scheme: dark)');
function updateTheme() {
  const dark = getComputedStyle(document.documentElement).colorScheme === 'dark';
  theme.textContent = dark ? 'Light mode' : 'Dark mode';
}
systemTheme.addEventListener('change', updateTheme);
theme.onclick = () => {
  document.documentElement.style.colorScheme =
    getComputedStyle(document.documentElement).colorScheme === 'dark' ? 'light' : 'dark';
  updateTheme();
};
updateTheme();
const chips = document.querySelectorAll('[data-filter]');
for (const chip of chips) {
  chip.onclick = () => {
    for (const button of chips) button.setAttribute('aria-pressed', button === chip);
    const filter = chip.dataset.filter;
    for (const section of document.querySelectorAll('section')) {
      let visible = 0;
      for (const item of section.querySelectorAll('article')) {
        item.hidden = filter !== 'all' && item.dataset.group !== filter;
        if (!item.hidden) visible++;
      }
      section.querySelector('.empty').hidden = visible > 0;
    }
  };
}
"""


def _text(value: str) -> str:
    # Make undecodable filenames and invisible controls visible in the UTF-8 file.
    return escape("".join(c if c.isprintable() else ascii(c)[1:-1] for c in value))


def _page(
    title: str,
    metrics: dict[str, int],
    filters: dict[str, int],
    sections: list[str],
) -> str:
    cards = "".join(
        f'<div class="kpi{" alert" if label == "Failed" and count else ""}">'
        f"{label}<strong>{count}</strong></div>"
        for label, count in metrics.items()
    )
    chips = "".join(
        f'<button data-filter="{key}" aria-pressed="{str(key == "all").lower()}">'
        f"{key.capitalize()} · {count}</button>"
        for key, count in filters.items()
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · unpackguard</title>
<style>{_STYLE}</style></head>
<body><header><div class="bar">
<svg viewBox="0 0 24 24" aria-hidden="true">
<path fill-rule="evenodd"
 d="M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M7 12l4 4 6-7-1.5-1.3-4.6 5.4-2.5-2.5z"/>
</svg>unpackguard<button id="theme">Dark mode</button></div></header>
<main><h1>{title}</h1><div class="summary">{cards}</div>
<div class="chips" role="group" aria-label="Filter results">{chips}</div>
{"".join(sections)}</main>
<script>{_SCRIPT}</script></body></html>"""


def _section(source: str, fmt: str, status: str, summary: str, items: str) -> str:
    hidden = " hidden" if items else ""
    return (
        f"<section><h2>{status}<bdi>{_text(source)}</bdi></h2>"
        f'<p class="meta">{_text(fmt)} · {summary}</p>{items}'
        f'<p class="empty" role="status"{hidden}>No matching results</p></section>'
    )


def _location(item: Finding | Artifact) -> str:
    fields = []
    if item.member is not None:
        fields.append(f"<code><bdi>{_text(item.member)}</bdi></code>")
    if item.ordinal is not None:
        fields.append(f"Entry #{item.ordinal}")
    if item.offset is not None:
        fields.append(f"Offset {item.offset}")
    if isinstance(item, Finding) and item.line is not None:
        fields.append(f"Line {item.line}")
    return "<p>" + " · ".join(fields) + "</p>" if fields else ""


def _finding(item: Finding) -> str:
    level = item.severity
    tone = "alert" if level >= Severity.HIGH else "accent"
    rule = RULES.get(item.rule_id)
    cwe = f'<span class="badge rule">CWE-{rule.cwe}</span>' if rule else ""
    hint = f'<p class="hint">Remediation: {_text(rule.remediation)}</p>' if rule else ""
    evidence = "".join(f"<p>{_text(k)}: <code>{_text(v)}</code></p>" for k, v in item.evidence)
    return (
        f'<article data-group="{level.value}"><div class="tags">'
        f'<span class="badge {tone}">{level.value.capitalize()}</span>'
        f'<span class="badge rule">{_text(item.rule_id)}</span>{cwe}</div>'
        f"{_location(item)}<p>{_text(item.message)}</p>{evidence}{hint}</article>"
    )


def format_html(reports: Sequence[AuditReport]) -> str:
    """Render an offline audit report grouped by archive, highest severity first."""
    counts = Counter(f.severity for r in reports for f in r.findings)
    passed = sum(r.passed for r in reports)
    metrics = {
        "Archives": len(reports),
        "Passed": passed,
        "Failed": len(reports) - passed,
        "Findings": counts.total(),
    }
    filters = {"all": counts.total(), **{s.value: counts[s] for s in reversed(Severity)}}
    sections = []
    for r in reports:
        status = (
            '<span class="badge accent">PASS</span>'
            if r.passed
            else ('<span class="badge alert">FAIL</span>')
        )
        summary = (
            f"{r.entry_count} entries · {r.compressed_bytes} bytes compressed · "
            f"{r.uncompressed_bytes} bytes uncompressed · Fail on {r.fail_on.value}"
        )
        if not r.complete:
            summary += " · Incomplete"
        findings = sorted(r.findings, key=lambda f: f.severity, reverse=True)
        items = "".join(_finding(f) for f in findings)
        sections.append(_section(r.source, r.archive_format, status, summary, items))
    return _page("Archive audit", metrics, filters, sections)


def _artifact(item: Artifact) -> str:
    group = "flag hits" if item.flags else "other"
    flags = "".join(
        f'<p class="flag accent">Flag: <code>{_text(flag)}</code></p>' for flag in item.flags
    )
    return (
        f'<article data-group="{group}"><span class="badge rule">{_text(item.kind)}</span>'
        f"{_location(item)}<p><code>{_text(item.preview)}</code></p>{flags}</article>"
    )


def format_ctf_html(reports: Sequence[CtfReport]) -> str:
    """Render an offline CTF report with a filter for artifacts containing flags."""
    total = sum(len(r.artifacts) for r in reports)
    hits = sum(bool(a.flags) for r in reports for a in r.artifacts)
    flags = sum(len(a.flags) for r in reports for a in r.artifacts)
    metrics = {"Archives": len(reports), "Artifacts": total, "With flags": hits, "Flags": flags}
    sections = [
        _section(
            r.source,
            r.archive_format,
            "",
            f"{len(r.artifacts)} artifacts",
            "".join(_artifact(a) for a in r.artifacts),
        )
        for r in reports
    ]
    return _page("CTF forensics", metrics, {"all": total, "flag hits": hits}, sections)
