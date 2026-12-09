"""Static dark-themed HTML report and Markdown audit log generator for TalosGuard."""

from __future__ import annotations

import html
import json
import os
import re
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.paths import ALERTS_LOG_PATH, ALERTS_REPORT_PATH, ensure_runtime_dirs

_REPORT_LOCK = threading.RLock()
_JSON_MARKER_RE = re.compile(r"<!--\s*TALOS_ALERT_JSON:\s*(\{.*?\})\s*-->")

LOG_HEADER = (
    "# TalosGuard — Storico Alert Comportamentali & Anti-Infostealer\n\n"
    "> Registro generato automaticamente da TalosGuard. Non rimuovere i commenti JSON se si desidera "
    "rigenerare il report HTML interattivo completo.\n\n"
)


def _utc_now_display() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _extract_folder_target(alert: dict[str, Any]) -> str:
    """Resolve the best folder or file path for the 'Apri Cartella' sysmonai://folder CTA."""
    for key in ("process_image", "target_object"):
        val = str(alert.get(key) or "").strip().strip('"')
        if val and (":\\" in val or val.startswith("\\\\")):
            return val
    return ""


def _build_cta_uris(alert: dict[str, Any]) -> dict[str, str]:
    """Construct persistent sysmonai:// custom protocol URIs for Toast and HTML Report."""
    wl_target = str(alert.get("process_image") or alert.get("process_name") or "").strip()
    folder_target = _extract_folder_target(alert)

    wl_uri = (
        f"sysmonai://whitelist?entry={urllib.parse.quote(wl_target, safe='')}"
        if wl_target
        else "sysmonai://stato"
    )
    folder_uri = (
        f"sysmonai://folder?path={urllib.parse.quote(folder_target, safe='')}"
        if folder_target
        else "sysmonai://stato"
    )
    return {
        "whitelist": wl_uri,
        "stato": "sysmonai://stato",
        "folder": folder_uri,
        "whitelist_target": wl_target,
        "folder_target": folder_target,
    }


def _sanitize_alert_for_marker(alert: dict[str, Any]) -> dict[str, Any]:
    """Keep compact alert fields inside the Markdown marker (excluding bulky raw_event_json)."""
    keys = (
        "id",
        "created_at",
        "channel",
        "event_id",
        "record_id",
        "trigger_rule",
        "process_image",
        "process_name",
        "process_id",
        "process_guid",
        "command_line",
        "target_object",
        "destination_ip",
        "destination_port",
        "risk_level",
        "confidence",
        "category",
        "summary_it",
        "technical_reason",
        "recommended_action",
        "ai_model",
        "is_simulated",
        "whitelisted",
    )
    compact = {k: alert.get(k) for k in keys if k in alert}
    compact.setdefault("created_at", _utc_now_display())
    compact.setdefault("risk_level", "MEDIUM")
    return compact


def _format_markdown_entry(alert: dict[str, Any]) -> str:
    compact = _sanitize_alert_for_marker(alert)
    marker_json = json.dumps(compact, ensure_ascii=False).replace("-->", "--\\u003e")
    ctas = _build_cta_uris(compact)

    risk = str(compact.get("risk_level") or "MEDIUM").upper()
    proc_name = str(compact.get("process_name") or compact.get("process_image") or "Sconosciuto")
    pid = int(compact.get("process_id") or 0)
    sim_tag = " [SIMULATO]" if compact.get("is_simulated") else ""
    created = str(compact.get("created_at") or _utc_now_display())
    rule = str(compact.get("trigger_rule") or "-")
    summary = str(compact.get("summary_it") or "-")
    reason = str(compact.get("technical_reason") or "-")
    action = str(compact.get("recommended_action") or "-")
    image = str(compact.get("process_image") or "-")
    cmdline = str(compact.get("command_line") or "-")
    target = str(compact.get("target_object") or "")
    dest_ip = str(compact.get("destination_ip") or "")
    dest_port = int(compact.get("destination_port") or 0)
    net_info = f"{dest_ip}:{dest_port}" if dest_ip else "-"

    lines = [
        f"<!-- TALOS_ALERT_JSON: {marker_json} -->",
        f"## [{risk}]{sim_tag} {proc_name} (PID {pid}) — {created}",
        f"- **Regola Trigger:** `{rule}` | **Canale:** `{compact.get('channel', '-')}` (EventID `{compact.get('event_id', '-')}`)",
        f"- **Categoria:** `{compact.get('category', '-')}` | **Confidenza AI:** `{compact.get('confidence', 0)}%` (`{compact.get('ai_model', '-')}`)",
        f"- **Immagine Processo:** `{image}`",
        f"- **Riga di Comando:** `{cmdline}`",
    ]
    if target:
        lines.append(f"- **Oggetto / File Target:** `{target}`")
    if dest_ip:
        lines.append(f"- **Connessione Rete:** `{net_info}`")
    lines.extend(
        [
            f"- **Sintesi AI:** {summary}",
            f"- **Dettaglio Tecnico:** {reason}",
            f"- **Azione Consigliata:** {action}",
            (
                f"- **Azioni Rapide:** [Metti in Whitelist]({ctas['whitelist']}) | "
                f"[Stato Sentinella]({ctas['stato']}) | [Apri Cartella]({ctas['folder']})"
            ),
            "\n---\n",
        ]
    )
    return "\n".join(lines)


def parse_alerts_from_markdown(log_path: Path | None = None) -> list[dict[str, Any]]:
    """Parse structured alerts from alerts_log.md in reverse chronological order (newest first)."""
    target_log = log_path or ALERTS_LOG_PATH
    if not target_log.is_file():
        return []
    try:
        text = target_log.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []

    parsed: list[dict[str, Any]] = []
    for match in _JSON_MARKER_RE.finditer(text):
        raw = match.group(1)
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed.append(obj)
        except json.JSONDecodeError:
            continue
    parsed.reverse()
    return parsed


def _render_alert_card_html(alert: dict[str, Any], idx: int) -> str:
    risk = str(alert.get("risk_level") or "INFO").upper()
    if risk not in ("HIGH", "MEDIUM", "LOW", "INFO"):
        risk = "MEDIUM"

    ctas = _build_cta_uris(alert)
    proc_name = html.escape(str(alert.get("process_name") or os.path.basename(str(alert.get("process_image") or "")) or "Processo Sconosciuto"))
    proc_img = html.escape(str(alert.get("process_image") or "N/D"))
    pid = int(alert.get("process_id") or 0)
    rule = html.escape(str(alert.get("trigger_rule") or "N/D"))
    channel = html.escape(str(alert.get("channel") or "N/D"))
    event_id = int(alert.get("event_id") or 0)
    category = html.escape(str(alert.get("category") or "suspicious_activity"))
    confidence = int(alert.get("confidence") or 0)
    created = html.escape(str(alert.get("created_at") or ""))
    ai_model = html.escape(str(alert.get("ai_model") or "heuristic"))
    summary = html.escape(str(alert.get("summary_it") or "Nessuna sintesi disponibile."))
    reason = html.escape(str(alert.get("technical_reason") or ""))
    rec_action = html.escape(str(alert.get("recommended_action") or ""))
    cmdline = html.escape(str(alert.get("command_line") or ""))
    target_obj = html.escape(str(alert.get("target_object") or ""))
    dest_ip = str(alert.get("destination_ip") or "").strip()
    dest_port = int(alert.get("destination_port") or 0)
    net_str = html.escape(f"{dest_ip}:{dest_port}" if dest_ip else "")

    badges_extra = ""
    if alert.get("is_simulated"):
        badges_extra += '<span class="tag tag-sim">SIMULATO</span>'
    if alert.get("whitelisted"):
        badges_extra += '<span class="tag tag-wl">IN WHITELIST</span>'

    search_blob = html.escape(
        f"{risk} {proc_name} {proc_img} {rule} {category} {summary} {cmdline} {target_obj} {net_str}".lower()
    )

    details_rows = [
        f'<div class="kv"><span>Percorso Eseguibile</span><code>{proc_img}</code></div>',
    ]
    if cmdline:
        details_rows.append(f'<div class="kv"><span>Command Line</span><code>{cmdline}</code></div>')
    if target_obj:
        details_rows.append(f'<div class="kv"><span>Target / Risorsa</span><code>{target_obj}</code></div>')
    if net_str:
        details_rows.append(f'<div class="kv"><span>Endpoint Remoto</span><code>{net_str}</code></div>')
    if reason:
        details_rows.append(f'<div class="kv"><span>Analisi Tecnica</span><p>{reason}</p></div>')
    if rec_action:
        details_rows.append(f'<div class="kv"><span>Azione Consigliata</span><p class="rec">{rec_action}</p></div>')

    wl_disabled = "" if ctas["whitelist_target"] else ' style="opacity:0.5;pointer-events:none;"'
    folder_disabled = "" if ctas["folder_target"] else ' style="opacity:0.5;pointer-events:none;"'

    return f"""
    <article class="alert-card risk-{risk.lower()}" data-risk="{risk}" data-search="{search_blob}">
      <header class="card-head">
        <div class="head-left">
          <span class="risk-badge risk-badge-{risk.lower()}">{risk}</span>
          <strong class="proc-title">{proc_name}</strong>
          <span class="pid-pill">PID {pid}</span>
          {badges_extra}
        </div>
        <div class="head-right">
          <span class="meta-pill">{channel} #{event_id}</span>
          <span class="meta-pill">Confidenza {confidence}% ({ai_model})</span>
          <time class="ts">{created}</time>
        </div>
      </header>
      <div class="rule-bar">
        <span class="rule-label">Regola:</span> <code>{rule}</code>
        <span class="cat-label">Categoria:</span> <code>{category}</code>
      </div>
      <p class="summary-it">{summary}</p>
      <div class="details-grid">
        {''.join(details_rows)}
      </div>
      <footer class="cta-bar">
        <a class="cta-btn cta-wl" href="{html.escape(ctas['whitelist'])}"{wl_disabled}>Metti in Whitelist</a>
        <a class="cta-btn cta-state" href="{html.escape(ctas['stato'])}">Stato Sentinella</a>
        <a class="cta-btn cta-folder" href="{html.escape(ctas['folder'])}"{folder_disabled}>Apri Cartella</a>
      </footer>
    </article>
    """


def _build_full_html(alerts: list[dict[str, Any]]) -> str:
    counts = {"TOTAL": len(alerts), "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in alerts:
        lvl = str(item.get("risk_level") or "INFO").upper()
        if lvl in counts:
            counts[lvl] += 1

    generated_at = _utc_now_display()
    if alerts:
        cards_html = "\n".join(_render_alert_card_html(a, i) for i, a in enumerate(alerts))
    else:
        cards_html = """
        <div class="empty-state">
          <h3>Nessun Alert Registrato</h3>
          <p>La sentinella TalosGuard non ha rilevato eventi malevoli o lo storico e stato azzerato.</p>
        </div>
        """

    return f"""<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TalosGuard — Report Storico Alert</title>
  <style>
    :root {{
      --bg: #090d16;
      --surface: #111827;
      --surface-2: #172033;
      --border: #22304a;
      --text: #e5edf8;
      --muted: #93a4bd;
      --cyan: #06b6d4;
      --green: #10b981;
      --amber: #f59e0b;
      --red: #ef4444;
      --slate: #64748b;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px 20px 60px;
    }}
    .container {{ max-width: 1140px; margin: 0 auto; }}
    .top-header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 22px;
    }}
    .brand h1 {{ font-size: 1.5rem; letter-spacing: 0.4px; color: #fff; }}
    .brand p {{ font-size: 0.86rem; color: var(--muted); margin-top: 3px; }}
    .header-actions {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
    .stats-row {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px; margin-bottom: 20px;
    }}
    .stat-box {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px;
    }}
    .stat-box .lbl {{ font-size: 0.76rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.7px; }}
    .stat-box .val {{ font-size: 1.65rem; font-weight: 700; margin-top: 4px; }}
    .val-high {{ color: var(--red); }}
    .val-medium {{ color: var(--amber); }}
    .val-low {{ color: var(--cyan); }}
    .val-info {{ color: var(--muted); }}
    .toolbar {{
      display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center;
      margin-bottom: 18px; background: var(--surface); padding: 12px 14px;
      border-radius: 10px; border: 1px solid var(--border);
    }}
    .filter-group {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    .filter-btn {{
      background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
      padding: 6px 13px; border-radius: 6px; cursor: pointer; font-size: 0.83rem; font-weight: 600;
    }}
    .filter-btn.active {{ border-color: var(--cyan); color: var(--cyan); background: rgba(6, 182, 212, 0.12); }}
    .search-input {{
      background: var(--bg); color: var(--text); border: 1px solid var(--border);
      padding: 7px 12px; border-radius: 6px; min-width: 260px; font-size: 0.86rem;
    }}
    .alert-list {{ display: flex; flex-direction: column; gap: 16px; }}
    .alert-card {{
      background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--slate);
      border-radius: 10px; padding: 16px 18px;
    }}
    .alert-card.risk-high {{ border-left-color: var(--red); }}
    .alert-card.risk-medium {{ border-left-color: var(--amber); }}
    .alert-card.risk-low {{ border-left-color: var(--cyan); }}
    .card-head {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
      margin-bottom: 10px;
    }}
    .head-left, .head-right {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    .risk-badge {{
      font-size: 0.74rem; font-weight: 700; padding: 3px 9px; border-radius: 999px; letter-spacing: 0.6px;
    }}
    .risk-badge-high {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); }}
    .risk-badge-medium {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.45); }}
    .risk-badge-low {{ background: rgba(6, 182, 212, 0.18); color: #67e8f9; border: 1px solid rgba(6, 182, 212, 0.45); }}
    .risk-badge-info {{ background: rgba(100, 116, 139, 0.22); color: #cbd5e1; border: 1px solid rgba(100, 116, 139, 0.45); }}
    .proc-title {{ font-size: 1.05rem; color: #fff; }}
    .pid-pill, .meta-pill, .tag {{
      font-size: 0.75rem; padding: 2px 8px; border-radius: 5px; background: var(--surface-2);
      color: var(--muted); border: 1px solid var(--border);
    }}
    .tag-sim {{ color: #c084fc; border-color: rgba(192, 132, 252, 0.4); background: rgba(192, 132, 252, 0.12); }}
    .tag-wl {{ color: #6ee7b7; border-color: rgba(16, 185, 129, 0.4); background: rgba(16, 185, 129, 0.12); }}
    .ts {{ font-size: 0.78rem; color: var(--muted); }}
    .rule-bar {{ font-size: 0.82rem; color: var(--muted); margin-bottom: 10px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
    code {{
      font-family: Consolas, "Cascadia Mono", monospace; font-size: 0.81rem;
      background: #0b101b; padding: 2px 7px; border-radius: 4px; color: #93c5fd;
      word-break: break-all;
    }}
    .summary-it {{
      font-size: 0.96rem; color: #f8fafc; background: rgba(255, 255, 255, 0.03);
      padding: 10px 12px; border-radius: 7px; border: 1px solid rgba(255,255,255,0.06);
      margin-bottom: 12px;
    }}
    .details-grid {{ display: flex; flex-direction: column; gap: 7px; margin-bottom: 14px; }}
    .kv {{ display: grid; grid-template-columns: 165px 1fr; gap: 10px; font-size: 0.84rem; align-items: baseline; }}
    .kv span {{ color: var(--muted); font-weight: 600; }}
    .kv p {{ color: var(--text); }}
    .kv p.rec {{ color: #fcd34d; }}
    .cta-bar {{ display: flex; gap: 10px; flex-wrap: wrap; padding-top: 10px; border-top: 1px solid var(--border); }}
    .cta-btn {{
      text-decoration: none; font-size: 0.82rem; font-weight: 600; padding: 7px 13px;
      border-radius: 6px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
      transition: border-color 0.15s, background 0.15s;
    }}
    .cta-btn:hover {{ border-color: var(--cyan); background: rgba(6, 182, 212, 0.14); }}
    .cta-wl {{ border-color: rgba(16, 185, 129, 0.45); color: #6ee7b7; }}
    .cta-danger {{ border-color: rgba(239, 68, 68, 0.5); color: #fca5a5; }}
    .cta-danger:hover {{ border-color: var(--red); background: rgba(239, 68, 68, 0.16); }}
    .empty-state {{
      text-align: center; padding: 48px 20px; background: var(--surface);
      border: 1px dashed var(--border); border-radius: 12px; color: var(--muted);
    }}
    .empty-state h3 {{ color: var(--text); margin-bottom: 6px; }}
    @media (max-width: 680px) {{
      .kv {{ grid-template-columns: 1fr; gap: 3px; }}
      .search-input {{ width: 100%; min-width: 0; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="top-header">
      <div class="brand">
        <h1>TalosGuard — Report Storico Alert</h1>
        <p>Ultimo aggiornamento: {generated_at} &bull; Azioni persistenti attive tramite protocollo <code>sysmonai://</code></p>
      </div>
      <div class="header-actions">
        <a class="cta-btn cta-state" href="sysmonai://stato">Apri Cruscotto Sentinella</a>
        <a class="cta-btn cta-danger" href="sysmonai://clear" onclick="return confirm('Azzerare alerts_log.md, database alert e report HTML?');">Azzera Storico (sysmonai://clear)</a>
      </div>
    </header>

    <section class="stats-row">
      <div class="stat-box"><div class="lbl">Totale Alert</div><div class="val">{counts['TOTAL']}</div></div>
      <div class="stat-box"><div class="lbl">Rischio Alto (HIGH)</div><div class="val val-high">{counts['HIGH']}</div></div>
      <div class="stat-box"><div class="lbl">Rischio Medio (MEDIUM)</div><div class="val val-medium">{counts['MEDIUM']}</div></div>
      <div class="stat-box"><div class="lbl">Rischio Basso (LOW)</div><div class="val val-low">{counts['LOW']}</div></div>
      <div class="stat-box"><div class="lbl">Informativi (INFO)</div><div class="val val-info">{counts['INFO']}</div></div>
    </section>

    <section class="toolbar">
      <div class="filter-group" id="riskFilters">
        <button class="filter-btn active" data-filter="ALL">Tutti ({counts['TOTAL']})</button>
        <button class="filter-btn" data-filter="HIGH">HIGH ({counts['HIGH']})</button>
        <button class="filter-btn" data-filter="MEDIUM">MEDIUM ({counts['MEDIUM']})</button>
        <button class="filter-btn" data-filter="LOW">LOW ({counts['LOW']})</button>
        <button class="filter-btn" data-filter="INFO">INFO ({counts['INFO']})</button>
      </div>
      <input type="search" id="searchInput" class="search-input" placeholder="Filtra per processo, regola, percorso, IP..." />
    </section>

    <main class="alert-list" id="alertList">
      {cards_html}
    </main>
  </div>

  <script>
    (function() {{
      const buttons = document.querySelectorAll('#riskFilters .filter-btn');
      const searchInput = document.getElementById('searchInput');
      const cards = document.querySelectorAll('#alertList .alert-card');
      let activeRisk = 'ALL';

      function applyFilters() {{
        const q = (searchInput.value || '').trim().toLowerCase();
        cards.forEach(card => {{
          const r = card.getAttribute('data-risk');
          const s = card.getAttribute('data-search') || '';
          const matchRisk = (activeRisk === 'ALL' || r === activeRisk);
          const matchText = (!q || s.includes(q));
          card.style.display = (matchRisk && matchText) ? '' : 'none';
        }});
      }}

      buttons.forEach(btn => {{
        btn.addEventListener('click', () => {{
          buttons.forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          activeRisk = btn.getAttribute('data-filter');
          applyFilters();
        }});
      }});
      searchInput.addEventListener('input', applyFilters);
    }})();
  </script>
</body>
</html>
"""


def regenerate_report_from_markdown(
    log_path: Path | None = None,
    report_path: Path | None = None,
) -> Path:
    """Regenerate alerts_report.html from alerts_log.md."""
    with _REPORT_LOCK:
        ensure_runtime_dirs()
        target_log = log_path or ALERTS_LOG_PATH
        target_report = report_path or ALERTS_REPORT_PATH
        target_report.parent.mkdir(parents=True, exist_ok=True)

        alerts = parse_alerts_from_markdown(target_log)
        html_doc = _build_full_html(alerts)
        target_report.write_text(html_doc, encoding="utf-8")
        return target_report


def record_alert_and_regenerate(
    alert: dict[str, Any],
    log_path: Path | None = None,
    report_path: Path | None = None,
) -> Path:
    """Append a newly generated alert to alerts_log.md and regenerate alerts_report.html."""
    with _REPORT_LOCK:
        ensure_runtime_dirs()
        target_log = log_path or ALERTS_LOG_PATH
        target_report = report_path or ALERTS_REPORT_PATH
        target_log.parent.mkdir(parents=True, exist_ok=True)

        if not target_log.is_file() or target_log.stat().st_size == 0:
            target_log.write_text(LOG_HEADER, encoding="utf-8")

        entry = _format_markdown_entry(alert)
        with target_log.open("a", encoding="utf-8") as fh:
            fh.write(entry + "\n")

        return regenerate_report_from_markdown(log_path=target_log, report_path=target_report)


def clear_log_and_report(
    log_path: Path | None = None,
    report_path: Path | None = None,
) -> None:
    """Reset alerts_log.md and regenerate an empty alerts_report.html."""
    with _REPORT_LOCK:
        ensure_runtime_dirs()
        target_log = log_path or ALERTS_LOG_PATH
        target_report = report_path or ALERTS_REPORT_PATH
        target_log.parent.mkdir(parents=True, exist_ok=True)
        target_log.write_text(LOG_HEADER, encoding="utf-8")
        regenerate_report_from_markdown(log_path=target_log, report_path=target_report)
