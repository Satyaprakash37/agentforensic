"""Data loaders and Streamlit renderers for Phase 2 through 5 evidence."""

from __future__ import annotations

import html
import json
import sqlite3
from pathlib import Path
from typing import Any

from src.analysis.attribution_engine import DISCLAIMER
from src.evidence.integrity_verifier import IntegrityResult, verify_vault


VAULT_COLUMNS = (
    "seq_no",
    "event_id",
    "actor",
    "action",
    "target",
    "permission",
    "source_type",
    "record_hash",
    "signature",
    "key_id",
    "prev_hash",
    "event_json",
)
PALETTE = {
    "background": "#F4F6F8",
    "surface": "#FFFFFF",
    "border": "#D8DEE4",
    "text": "#1F2328",
    "navy": "#1B365D",
    "verified": "#1E6E38",
    "tampered": "#B42318",
    "inferred": "#946200",
    "unresolved": "#58616C",
    "corroborated": "#147D73",
}


def _read_only_connection(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    if not path.is_file():
        raise FileNotFoundError(f"Evidence vault not found: {path}")
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)


def load_run_ids(vault_db_path: str | Path) -> list[str]:
    """Read distinct run identifiers from the vault without opening it writable."""
    connection = _read_only_connection(vault_db_path)
    try:
        rows = connection.execute(
            "SELECT DISTINCT run_id FROM evidence_vault ORDER BY run_id"
        ).fetchall()
    finally:
        connection.close()
    return [str(row[0]) for row in rows]


def load_vault_records(
    vault_db_path: str | Path,
    run_id: str,
) -> list[dict[str, Any]]:
    """Load a run's vault rows through a read-only SQLite connection."""
    connection = _read_only_connection(vault_db_path)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """
            SELECT seq_no, event_id, actor, action, target, permission,
                   source_type, record_hash, signature, key_id, prev_hash,
                   event_json
            FROM evidence_vault
            WHERE run_id = ?
            ORDER BY seq_no
            """,
            (run_id,),
        ).fetchall()
    finally:
        connection.close()
    return [dict(row) for row in rows]


def _load_json_object(path: str | Path) -> dict[str, Any]:
    json_path = Path(path)
    with json_path.open("r", encoding="utf-8") as json_file:
        value = json.load(json_file)
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {json_path}")
    return value


def load_prov_json(prov_json_path: str | Path) -> dict[str, Any]:
    """Read and validate the top-level object of a PROV JSON file."""
    value = _load_json_object(prov_json_path)
    for required_key in ("agent", "activity", "entity", "used"):
        if required_key not in value:
            raise ValueError(f"PROV JSON is missing {required_key!r}")
    return value


def load_gap_report(gaps_json_path: str | Path) -> dict[str, Any]:
    """Read a Phase 4 gap report."""
    return _load_json_object(gaps_json_path)


def load_attribution_report(
    attribution_json_path: str | Path,
) -> dict[str, Any]:
    """Read a Phase 4 attribution report and require its disclaimer."""
    value = _load_json_object(attribution_json_path)
    if value.get("disclaimer") != DISCLAIMER:
        raise ValueError("Attribution report has a missing or unexpected disclaimer")
    return value


def load_evaluation_data(
    results_path: str | Path,
    summary_path: str | Path,
) -> tuple[dict[str, Any], str]:
    """Load Phase 5 JSON metrics and the Markdown evaluation table."""
    results = _load_json_object(results_path)
    if "aggregate" not in results or "per_scenario" not in results:
        raise ValueError("Evaluation results need aggregate and per_scenario sections")
    summary = Path(summary_path).read_text(encoding="utf-8")
    return results, summary


def _integrity_record_map(result: IntegrityResult) -> dict[str, dict[str, Any]]:
    return {
        record["event_id"]: record
        for record in result.details
    }


def _render_help_banner(st: Any, view_description: str, next_step: str) -> None:
    st.caption(f"{view_description} {next_step}")


def _records_from_report(
    value: list[dict[str, Any]] | dict[str, Any],
    key: str,
) -> list[dict[str, Any]]:
    records = value if isinstance(value, list) else value.get(key, [])
    return [record for record in records if isinstance(record, dict)]


def _render_empty_state(st: Any, helper_text: str) -> None:
    with st.container(border=True):
        st.markdown(":material/inbox:")
        st.markdown("**No records to display**")
        st.caption(helper_text)


def _event_table_rows(
    events: list[dict[str, Any]],
    integrity_by_id: dict[str, dict[str, Any]],
    invalid_signature_ids: set[str],
) -> list[dict[str, Any]]:
    rows = []
    for event in events:
        event_id = str(event.get("event_id", ""))
        verification = integrity_by_id.get(event_id, {})
        rows.append(
            {
                "Seq": event.get("seq_no", ""),
                "Event ID": event_id[:12],
                "Actor": event.get("actor", ""),
                "Action": event.get("action", ""),
                "Target": event.get("target", ""),
                "Permission": event.get("permission", ""),
                "Source Type": event.get("source_type", ""),
                "Integrity": (
                    "VERIFIED"
                    if verification.get("status") == "verified"
                    else "TAMPERED"
                ),
                "Signature": (
                    "INVALID"
                    if event_id in invalid_signature_ids
                    or event_id not in integrity_by_id
                    else "VALID"
                ),
            }
        )
    return rows


def _render_event_table(
    st: Any,
    rows: list[dict[str, Any]],
    *,
    height: int | None = None,
) -> None:
    import pandas as pd

    if not rows:
        _render_empty_state(
            st,
            "Select a run with captured events to review its evidence records.",
        )
        return

    frame = pd.DataFrame(rows)
    badge_styles = {
        "VERIFIED": "background-color: #E6F4EA; color: #1E6E38",
        "VALID": "background-color: #E6F4EA; color: #1E6E38",
        "TAMPERED": "background-color: #FDE8E7; color: #B42318",
        "INVALID": "background-color: #FDE8E7; color: #B42318",
    }

    def style_rows(row: Any) -> list[str]:
        styles = [
            "background-color: #FFFFFF; color: #1F2328; "
            "border-bottom: 1px solid #D8DEE4"
        ] * len(row)
        for column in ("Integrity", "Signature"):
            styles[row.index.get_loc(column)] += (
                f"; {badge_styles[row[column]]}; border-radius: 12px; "
                "font-weight: 700; text-align: center"
            )
        styles[row.index.get_loc("Event ID")] += (
            '; font-family: "SFMono-Regular", Consolas, monospace'
        )
        return styles

    st.dataframe(
        frame.style.apply(style_rows, axis=1),
        width="stretch",
        height=height,
        hide_index=True,
        alt="Captured evidence events with integrity and signature status",
    )


def render_evidence_vault(
    vault_db_path: str | Path,
    run_id: str,
) -> None:
    """Render read-only vault rows, integrity states, and selected details."""
    import streamlit as st

    _render_help_banner(
        st,
        "Evidence Vault · Recorded events and cryptographic verification for this run.",
        "Verify the records, then select one to inspect its full event and hashes.",
    )
    st.subheader("Evidence Vault")

    try:
        records = load_vault_records(vault_db_path, run_id)
    except (FileNotFoundError, sqlite3.Error) as error:
        st.info(f"Evidence records are unavailable: {error}")
        return
    if not records:
        _render_empty_state(
            st,
            "This run has no captured evidence records to inspect.",
        )
        return

    action_col, run_col = st.columns([1, 3], vertical_alignment="center")
    with action_col:
        verify_clicked = st.button(
            "Verify All",
            key=f"verify-all-{run_id}",
            type="primary",
        )
    with run_col:
        st.caption(f"Run ID: {run_id}")
    try:
        integrity_result = verify_vault(vault_db_path)
        if verify_clicked:
            integrity_result = verify_vault(vault_db_path)
    except (FileNotFoundError, sqlite3.Error) as error:
        st.error(f"Integrity verification failed: {error}")
        return
    integrity_by_id = _integrity_record_map(integrity_result)
    invalid_signature_ids = {
        record["event_id"]
        for record in integrity_result.invalid_signature_records
    }
    st.caption(
        f"{integrity_result.verified_count} verified · "
        f"{len(integrity_result.broken_chain_records)} broken chain · "
        f"{len(integrity_result.invalid_signature_records)} invalid signatures"
    )
    rows = _event_table_rows(
        [
            json.loads(record["event_json"])
            for record in records
        ],
        integrity_by_id,
        invalid_signature_ids,
    )
    _render_event_table(st, rows, height=330)

    st.markdown("#### Record details")
    selected_event_id = st.selectbox(
        "Select a record",
        options=[record["event_id"] for record in records],
        key=f"vault-record-{run_id}",
    )
    selected = next(
        record for record in records if record["event_id"] == selected_event_id
    )
    detail_columns = st.columns([1.4, 1])
    with detail_columns[0].container(border=True):
        st.markdown("**Event JSON**")
        st.json(json.loads(selected["event_json"]))
    with detail_columns[1].container(border=True):
        st.markdown("**Chain and signature**")
        for label, key in (
            ("Previous hash", "prev_hash"),
            ("Record hash", "record_hash"),
            ("Signature", "signature"),
            ("Key ID", "key_id"),
        ):
            st.caption(label)
            st.code(str(selected[key]), wrap_lines=True)


def _prov_nodes(prov_data: dict[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    nodes: dict[str, tuple[str, dict[str, Any]]] = {}
    for collection, prov_type in (
        ("agent", "Agent"),
        ("activity", "Activity"),
        ("entity", "Entity"),
    ):
        for node_id, attributes in prov_data.get(collection, {}).items():
            nodes[node_id] = (prov_type, attributes)
    return nodes


def _prov_edges(prov_data: dict[str, Any]) -> list[tuple[str, str, str]]:
    endpoint_fields = {
        "used": ("prov:activity", "prov:entity"),
        "wasAssociatedWith": ("prov:activity", "prov:agent"),
        "wasInformedBy": ("prov:informed", "prov:informant"),
        "informed": ("informed", "recipient"),
        "withPermission": ("entity", "permission"),
        "produced": ("activity", "entity"),
    }
    edges = []
    for relation, (source_field, target_field) in endpoint_fields.items():
        for attributes in prov_data.get(relation, {}).values():
            source = attributes.get(source_field)
            target = attributes.get(target_field)
            if isinstance(source, str) and isinstance(target, str):
                edges.append((source, target, relation))
    return edges


def render_provenance_graph(
    prov_json_path: str | Path,
    run_id: str,
) -> None:
    """Render a self-contained interactive graph from Phase 3 PROV JSON."""
    import streamlit as st
    import streamlit.components.v1 as components
    from pyvis.network import Network

    _render_help_banner(
        st,
        "The provenance relationships between agents, activities, and evidence.",
        "Follow the arrows to trace how an event was produced and which evidence it used.",
    )
    try:
        prov_data = load_prov_json(prov_json_path)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        st.error(str(error))
        return

    node_colors = {
        "Agent": PALETTE["navy"],
        "Activity": PALETTE["surface"],
        "Entity": PALETTE["verified"],
    }
    nodes = _prov_nodes(prov_data)
    graph = Network(
        height="650px",
        width="100%",
        directed=True,
        bgcolor=PALETTE["surface"],
        font_color="#E8EAED",
        cdn_resources="in_line",
    )
    graph.toggle_physics(True)
    for node_id, (prov_type, attributes) in sorted(nodes.items()):
        border = (
            PALETTE["unresolved"] if prov_type == "Activity" else node_colors[prov_type]
        )
        graph.add_node(
            node_id,
            label=node_id,
            title=html.escape(json.dumps(attributes, sort_keys=True, default=str)),
            color={"background": node_colors[prov_type], "border": border},
            shape="dot",
        )
    for source, target, relation in _prov_edges(prov_data):
        if source in nodes and target in nodes:
            graph.add_edge(source, target, label=relation, title=relation)

    with st.container(border=True):
        st.subheader(f"Provenance Graph — {run_id}")
        st.caption("How to read this: nodes are agents, activities, or evidence; directed arrows show recorded provenance relationships.")
        components.html(graph.generate_html(), height=670, scrolling=True)
    with st.sidebar:
        st.markdown("#### Graph legend")
        for label, color in node_colors.items():
            st.markdown(
                f'<span style="color:{color}">●</span> {label}',
                unsafe_allow_html=True,
            )


def render_gap_report(gaps_json_path: str | Path) -> None:
    """Render Phase 4 gap counts, severity filters, and findings."""
    import pandas as pd
    import streamlit as st

    _render_help_banner(
        st,
        "Missing, duplicated, anomalous, or integrity-failing evidence in the event sequence.",
        "Use the severity filter to focus on critical gaps, then review the missing-evidence guidance.",
    )
    try:
        report = load_gap_report(gaps_json_path)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        st.error(str(error))
        return

    st.subheader("Gap Report")
    st.caption("How to investigate this screen: start with critical findings, then use each row's guidance to identify what evidence is missing.")
    counts = report.get("summary_by_severity", {})
    metrics = st.columns(5)
    metric_values = (
        ("Total events", report.get("event_count", 0)),
        ("Gap count", report.get("gap_count", 0)),
        ("INFO", counts.get("INFO", 0)),
        ("WARNING", counts.get("WARNING", 0)),
        ("CRITICAL", counts.get("CRITICAL", 0)),
    )
    for column, (label, value) in zip(metrics, metric_values):
        column.metric(label, value, border=True)

    gaps = report.get("gaps", [])
    if report.get("gap_count", len(gaps)) == 0:
        st.success(
            "All expected sequence events are present; the recorded sequence contains no detected gaps.",
            title="FORENSIC CHAIN INTACT — NO EVIDENCE GAPS DETECTED",
        )
        return

    severities = ["All", "INFO", "WARNING", "CRITICAL"]
    selected_severity = st.selectbox(
        "Severity filter",
        severities,
        key=f"gap-severity-{report.get('run_id', '')}",
    )
    if selected_severity != "All":
        gaps = [gap for gap in gaps if gap["severity"] == selected_severity]
    guidance_by_type = {
        "MISSING_SEQ": "An expected sequence number has no recorded event.",
        "DUPLICATE_SEQ": "Multiple records claim the same sequence number.",
        "ORPHAN_PARENT": "A referenced parent event is absent from the record.",
        "SOURCE_TYPE_ANOMALY": "Expected boundary-witness source evidence is missing or inconsistent.",
        "CORRELATION_MISMATCH": "The correlation identifier does not match the run's event chain.",
        "TIMESTAMP_ANOMALY": "Event timestamps do not follow the expected sequence order.",
        "INTEGRITY_FAILURE": "A hash, chain link, or digital signature failed verification.",
    }
    table_rows = [
        {
            "gap_type": gap["gap_type"],
            "severity": gap["severity"],
            "seq_no/event_id": gap.get("seq_no", gap.get("event_id")),
            "detail": gap["detail"],
            "guidance": guidance_by_type.get(
                gap["gap_type"],
                "Inspect the referenced event and confirm the expected evidence is recorded.",
            ),
        }
        for gap in gaps
    ]
    frame = pd.DataFrame(
        table_rows,
        columns=("gap_type", "severity", "seq_no/event_id", "detail", "guidance"),
    )

    def style_gap_row(row: Any) -> list[str]:
        styles = [
            "background-color: #12161C; color: #E8EAED"
        ] * len(row)
        severity_style = {
            "INFO": "background-color: #252A33; color: #D0D5DD",
            "WARNING": "background-color: #3A2B16; color: #FFD180",
            "CRITICAL": "background-color: #3B1C20; color: #FFB4AB",
        }.get(row["severity"], "#E8EAED")
        styles[row.index.get_loc("severity")] += (
            f"; {severity_style}; font-weight: 700"
        )
        return styles

    if frame.empty:
        st.info("No gaps match the selected severity.")
    else:
        st.dataframe(
            frame.style.apply(style_gap_row, axis=1),
            width="stretch",
            hide_index=True,
            alt="Evidence gaps with severity, event reference, detail, and missing-evidence guidance",
        )


def render_attribution_report(attribution_json_path: str | Path) -> None:
    """Render actor grades, source events, contributions, and disclaimer."""
    import streamlit as st

    _render_help_banner(
        st,
        "Evidence-supported assessments of agent actions and their confidence.",
        "Compare each grade with its cited source events and rationale; do not treat grades as legal conclusions.",
    )
    try:
        report = load_attribution_report(attribution_json_path)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        st.error(str(error))
        st.markdown(DISCLAIMER)
        return

    grade_styles = {
        "OBSERVED": ("#16351D", "#A5D6A7"),
        "CORROBORATED": ("#123B3A", "#8DE2D6"),
        "INFERRED": ("#3A2B16", "#FFD180"),
        "UNRESOLVED": ("#252A33", "#D0D5DD"),
        "CONTRADICTED": ("#3B1C20", "#FFB4AB"),
    }
    st.subheader("Attribution Report")
    st.caption("How to read this: each grade describes the relationship between a claim and its available evidence.")
    grade_explanations = (
        ("OBSERVED", "Directly present in an independent boundary record."),
        ("CORROBORATED", "Supported by additional independent evidence."),
        ("INFERRED", "Reasoned from indirect or incomplete evidence."),
        ("UNRESOLVED", "Available evidence does not settle the claim."),
        ("CONTRADICTED", "Available evidence conflicts with the claim."),
    )
    for grade, explanation in grade_explanations:
        background, foreground = grade_styles[grade]
        st.markdown(
            f'<div style="margin:0.25rem 0;color:#E8EAED">'
            f'<span style="display:inline-block;min-width:8.5rem;padding:0.2rem 0.55rem;'
            f'border-radius:0.35rem;background:{background};color:{foreground};'
            f'font-weight:700">{grade}</span> &nbsp; {explanation}</div>',
            unsafe_allow_html=True,
        )

    for index, assessment in enumerate(report.get("assessments", [])):
        grade = str(assessment.get("grade", "UNRESOLVED")).upper()
        background, foreground = grade_styles.get(
            grade,
            grade_styles["UNRESOLVED"],
        )
        with st.container(border=True):
            header_columns = st.columns((3, 2))
            header_columns[0].markdown(
                f"**Actor:** {assessment.get('actor', 'Unknown')}  \n"
                f"**Claimed action:** {assessment.get('claimed_action', 'Unknown')}"
            )
            header_columns[1].markdown(
                f'<span style="display:inline-block;padding:0.25rem 0.65rem;'
                f'border-radius:0.35rem;background:{background};color:{foreground};'
                f'font-weight:700">{html.escape(grade)}</span>',
                unsafe_allow_html=True,
            )
            st.markdown(
                f"**Confidence:** {assessment.get('confidence', 'Not specified')}"
            )
            st.markdown("**Source event IDs**")
            source_ids = assessment.get("source_event_ids", [])
            if source_ids:
                st.text("\n".join(str(event_id) for event_id in source_ids))
            else:
                st.text("No source events recorded.")
            st.markdown("**Rationale**")
            st.write(assessment.get("rationale", "No rationale provided."))

    st.markdown("#### Provenance contribution")
    for contribution in report.get("provenance_contribution", []):
        grade = str(contribution.get("grade", "UNRESOLVED")).upper()
        background, foreground = grade_styles.get(
            grade,
            grade_styles["UNRESOLVED"],
        )
        with st.container(border=True):
            st.markdown(
                f"**Actor:** {contribution.get('actor', 'Unknown')}  \n"
                f'<span style="display:inline-block;padding:0.2rem 0.55rem;'
                f'border-radius:0.35rem;background:{background};color:{foreground};'
                f'font-weight:700">{html.escape(grade)}</span>',
                unsafe_allow_html=True,
            )
            st.markdown("**Source event IDs**")
            source_ids = contribution.get("source_event_ids", [])
            st.text(
                "\n".join(str(event_id) for event_id in source_ids)
                if source_ids
                else "No source events recorded."
            )
            st.write(contribution.get("rationale", "No rationale provided."))
    st.markdown(DISCLAIMER)


def render_crime_scene(
    run_id: str,
    events: list[dict[str, Any]],
    gaps: list[dict[str, Any]] | dict[str, Any],
    attributions: list[dict[str, Any]] | dict[str, Any],
) -> None:
    """Render a causal reconstruction board from recorded run evidence."""
    import streamlit as st

    _render_help_banner(
        st,
        "A visual reconstruction of agent activity, evidence sequence, and integrity findings.",
        "Follow the causal arrows and event markers; inspect any pulsing beacon in the detailed reports.",
    )
    gap_records = _records_from_report(gaps, "gaps")
    attribution_records = _records_from_report(attributions, "assessments")
    ordered_events = sorted(
        (event for event in events if isinstance(event, dict)),
        key=lambda event: (
            event.get("seq_no") is None,
            event.get("seq_no", 0),
            str(event.get("event_id", "")),
        ),
    )
    contradictory_attribution = any(
        str(item.get("grade", "")).upper() == "CONTRADICTED"
        for item in attribution_records
    )
    integrity_gap = any(
        str(gap.get("gap_type", "")).upper() == "INTEGRITY_FAILURE"
        for gap in gap_records
    )
    flagged_event = any(
        str(event.get(key, "")).upper() in {"TAMPERED", "CONTRADICTED"}
        for event in ordered_events
        for key in ("integrity_status", "grade", "evidence_status")
    )
    is_tampered = integrity_gap or contradictory_attribution or flagged_event
    has_findings = bool(gap_records) or is_tampered
    status = (
        "TAMPERED / CONTRADICTED"
        if is_tampered
        else "GAPS DETECTED"
        if gap_records
        else "CHAIN VERIFIED"
    )
    status_color = "#FF6B6B" if is_tampered else "#FFD166"

    event_rows = []
    for index, event in enumerate(ordered_events, start=1):
        actor = html.escape(str(event.get("actor", "unknown")))
        action = html.escape(str(event.get("action", "unspecified action")))
        seq_no = html.escape(str(event.get("seq_no", index)))
        event_rows.append(
            f'<g class="event-row" transform="translate(0 {300 + index * 48})">'
            f'<circle cx="55" cy="0" r="17" fill="#E9B949" stroke="#FFF0B3" stroke-width="2"/>'
            f'<text x="55" y="5" text-anchor="middle" class="marker">E{index}</text>'
            f'<text x="92" y="-4" class="event-label">seq {seq_no} · {actor}</text>'
            f'<text x="92" y="15" class="event-label event-action">{action}</text>'
            f'</g>'
        )
    board_height = max(430, 330 + len(event_rows) * 48)
    finding_marker = (
        f'<g class="beacon {"tampered" if is_tampered else "warning"}" transform="translate(930 82)">'
        '<circle r="23" fill="none" stroke="currentColor" stroke-width="4" opacity=".45"/>'
        '<circle r="12" fill="currentColor"/>'
        f'<text x="0" y="43" text-anchor="middle" class="seal-label">'
        f'{"TAMPER" if is_tampered else "GAP ALERT"}</text></g>'
        if has_findings
        else '<g transform="translate(875 60)"><rect width="96" height="42" rx="21" fill="#16351D" stroke="#81C784" stroke-width="2"/><text x="48" y="26" text-anchor="middle" class="seal-label clean">CHAIN VERIFIED</text></g>'
    )
    board_html = f"""
    <style>
      .crime-board {{ background:#12161C; border:1px solid #303846; border-radius:10px; overflow:hidden; }}
      .crime-tape {{ padding:10px 14px; color:#171717; text-align:center; font-weight:800; letter-spacing:.12em;
        background:repeating-linear-gradient(135deg,#E9B949 0 18px,#242424 18px 36px); }}
      .crime-svg {{ display:block; width:100%; height:auto; background-color:#171C23;
        background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);
        background-size:28px 28px; }}
      .crime-svg text {{ font:14px sans-serif; fill:#E8EAED; }}
      .crime-svg .suspect {{ fill:#1A1F28; stroke:#9FB3C8; stroke-width:2; }}
      .crime-svg .suspect-label {{ font-weight:700; }}
      .crime-svg .target {{ fill:rgba(12,16,21,.35); stroke:#D9E2EC; stroke-width:3; stroke-dasharray:10 7; }}
      .crime-svg .chalk {{ fill:#D9E2EC; font-size:18px; font-weight:700; letter-spacing:.06em; }}
      .crime-svg .causal {{ fill:none; stroke:#AFC2D4; stroke-width:2.5; }}
      .crime-svg .marker {{ fill:#171717; font-size:11px; font-weight:800; }}
      .crime-svg .event-label {{ font-size:13px; font-weight:700; }}
      .crime-svg .event-action {{ fill:#C3CDD8; font-weight:400; }}
      .crime-svg .seal-label {{ fill:#171717; font-size:10px; font-weight:800; }}
      .crime-svg .seal-label.clean {{ fill:#A5D6A7; font-size:11px; }}
      .crime-svg .beacon {{ color:{status_color}; }}
      .crime-svg .beacon circle:first-child {{ animation:crime-pulse 1.4s ease-out infinite; transform-box:fill-box; transform-origin:center; }}
      @keyframes crime-pulse {{ 0% {{ transform:scale(.65); opacity:.8; }} 100% {{ transform:scale(1.8); opacity:0; }} }}
      @media (prefers-reduced-motion: reduce) {{ .crime-svg .beacon circle:first-child {{ animation:none; }} }}
    </style>
    <div class="crime-board">
      <div class="crime-tape">FORENSIC EVIDENCE — AI INCIDENT RECONSTRUCTION — DO NOT TAMPER</div>
      <svg class="crime-svg" viewBox="0 0 1000 {board_height}" role="img"
           aria-label="AI crime scene board showing agent suspects, the target system, and sequenced evidence">
        <defs><marker id="causal-arrow" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#AFC2D4"/></marker></defs>
        <text x="28" y="34" style="font-size:12px;fill:#AAB4C0">CASE / RUN: {html.escape(run_id)}</text>
        {finding_marker}
        <g>
          <rect class="suspect" x="42" y="75" width="178" height="52" rx="8"/><text class="suspect-label" x="131" y="106" text-anchor="middle">planner</text>
          <rect class="suspect" x="268" y="75" width="178" height="52" rx="8"/><text class="suspect-label" x="357" y="106" text-anchor="middle">retriever</text>
          <rect class="suspect" x="494" y="75" width="178" height="52" rx="8"/><text class="suspect-label" x="583" y="106" text-anchor="middle">tool_executor</text>
          <rect class="suspect" x="720" y="75" width="178" height="52" rx="8"/><text class="suspect-label" x="809" y="106" text-anchor="middle">reviewer</text>
        </g>
        <path class="causal" marker-end="url(#causal-arrow)" d="M131 127 C160 168 335 155 420 196"/>
        <path class="causal" marker-end="url(#causal-arrow)" d="M357 127 C390 158 440 166 465 194"/>
        <path class="causal" marker-end="url(#causal-arrow)" d="M583 127 C570 158 548 172 530 194"/>
        <path class="causal" marker-end="url(#causal-arrow)" d="M809 127 C760 170 620 161 575 196"/>
        <rect class="target" x="385" y="195" width="230" height="66" rx="8"/>
        <text class="chalk" x="500" y="224" text-anchor="middle">DIGITAL CHALK OUTLINE</text>
        <text x="500" y="246" text-anchor="middle" style="font-size:12px;fill:#D9E2EC">COMPROMISED TARGET / SYSTEM</text>
        <line x1="55" y1="282" x2="55" y2="{max(300, board_height - 24)}" stroke="#E9B949" stroke-width="2" opacity=".55"/>
        {''.join(event_rows)}
      </svg>
      <div class="crime-tape">FORENSIC EVIDENCE — AI INCIDENT RECONSTRUCTION — DO NOT TAMPER</div>
    </div>
    """

    st.subheader(f"AI Crime Scene Investigation Board — {run_id}")
    if not has_findings:
        st.success("No gaps, integrity failures, or contradicted assessments were supplied for this run.")
    else:
        st.warning(
            "Review the flagged evidence and related event records; this board is a visual aid, not a conclusion about intent."
        )
    st.markdown(board_html, unsafe_allow_html=True)

    key_finding = (
        "An integrity failure or contradicted assessment is present; inspect its cited records."
        if is_tampered
        else f"{len(gap_records)} gap finding(s) require review."
        if gap_records
        else "All expected sequence events are present with no reported contradictions."
    )
    if gap_records and not is_tampered:
        key_finding = str(gap_records[0].get("detail", key_finding))
    suspect_agents = sorted(
        {
            str(event.get("actor"))
            for event in ordered_events
            if event.get("actor")
        }
        | {
            str(item.get("actor"))
            for item in attribution_records
            if item.get("actor")
        }
    )
    summary_cards = st.columns(3)
    summary_cards[0].metric(
        "Suspect agents",
        ", ".join(suspect_agents) if suspect_agents else "None recorded",
        border=True,
    )
    summary_cards[1].metric("Evidence count", len(ordered_events), border=True)
    summary_cards[2].metric("Tamper status", status, border=True)
    detail_cards = st.columns(2)
    detail_cards[0].metric("Gaps", len(gap_records), border=True)
    with detail_cards[1].container(border=True):
        st.markdown("**Key finding**")
        st.write(key_finding)


def render_evaluation_summary(
    results_path: str | Path | None = None,
    summary_path: str | Path | None = None,
) -> None:
    """Render Phase 5 aggregate cards, scenario metrics, and Markdown summary."""
    import pandas as pd
    import streamlit as st

    _render_help_banner(
        st,
        "Aggregate and per-scenario measures of forensic capture and analysis quality.",
        "Compare scenario metrics, then read the summary to understand where evaluation performance differs.",
    )
    evidence_dir = Path(__file__).resolve().parents[2] / "evidence"
    result_file = (
        Path(results_path)
        if results_path is not None
        else evidence_dir / "evaluation_results.json"
    )
    markdown_file = (
        Path(summary_path)
        if summary_path is not None
        else evidence_dir / "evaluation_summary.md"
    )
    try:
        results, summary_markdown = load_evaluation_data(
            result_file,
            markdown_file,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as error:
        st.error(str(error))
        return

    st.subheader("Evaluation Summary")
    st.caption("How to read this: aggregate cards summarize all scenarios; the table breaks results down by scenario.")
    aggregate = results["aggregate"]
    metrics = list(aggregate.items())
    for start in range(0, len(metrics), 4):
        columns = st.columns(4)
        for column, (label, value) in zip(columns, metrics[start : start + 4]):
            column.metric(label.replace("_", " ").title(), f"{value:.3f}", border=True)

    scenario_rows = []
    for name, scenario in results["per_scenario"].items():
        scenario_rows.append({"scenario": name, **scenario["metrics"]})
    scenario_frame = pd.DataFrame(scenario_rows)

    def style_evaluation_row(row: Any) -> list[str]:
        styles = [
            f"background-color: {'#12161C' if row.name % 2 == 0 else '#1A1F28'}; "
            "color: #E8EAED"
        ] * len(row)
        scenario_column = row.index.get_loc("scenario")
        styles[scenario_column] += (
            '; font-family: "SFMono-Regular", Consolas, monospace'
        )
        return styles

    st.dataframe(
        scenario_frame.style.apply(style_evaluation_row, axis=1),
        width="stretch",
        hide_index=True,
        alt="Phase 5 evaluation metrics broken down by scenario",
    )
    st.markdown(summary_markdown)
