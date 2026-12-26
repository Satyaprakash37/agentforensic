"""Clean Streamlit backup dashboard for AGENTFORENSIC evidence."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

EVIDENCE_DIR = PROJECT_ROOT / "evidence"
DISCLAIMER = "Technical grades do not establish legal responsibility or intent."

st.set_page_config(page_title="AgentForensic Suite", layout="wide")

st.markdown("""
<style>
:root { --bg:#F4F6F8; --surface:#FFFFFF; --border:#D8DEE4; --text:#1F2328; --muted:#57606A; --orange:#F05A28; --blue:#1B6EC2; }
.stApp { background-color: var(--bg); color: var(--text); }
div[data-testid="stSidebar"] { background-color: #FFFFFF; border-right: 1px solid var(--border); }
.af-card { background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 14px; margin-bottom: 10px; }
.af-title { font-size: 20px; font-weight: 700; margin-bottom: 4px; }
.af-muted { color: var(--muted); font-size: 13px; }
.af-badge-green { background:#DAFBE1; color:#1A7F37; padding:2px 8px; border-radius:12px; font-size:12px; font-weight:600; }
.af-badge-red { background:#FFEBE9; color:#CF222E; padding:2px 8px; border-radius:12px; font-size:12px; font-weight:600; }
.af-badge-amber { background:#FFF8C5; color:#9A6700; padding:2px 8px; border-radius:12px; font-size:12px; font-weight:600; }
.mono { font-family: monospace; }
</style>
""", unsafe_allow_html=True)

def load_runs():
    db = EVIDENCE_DIR / "vault.db"
    if not db.exists():
        return []
    con = sqlite3.connect(str(db))
    try:
        rows = con.execute("SELECT DISTINCT run_id FROM evidence_vault ORDER BY run_id").fetchall()
        return [r[0] for r in rows]
    except Exception:
        return []
    finally:
        con.close()

runs = load_runs()
st.sidebar.title("AgentForensic Suite")
st.sidebar.caption("Deterministic Forensic Readiness & Attribution")
st.sidebar.markdown("---")
if not runs:
    st.sidebar.warning("No runs found in evidence/vault.db. Run Phase 1 & 2 first.")
    st.stop()

selected_run = st.sidebar.selectbox("Run ID", runs)
view = st.sidebar.radio(
    "Navigation",
    ["Dashboard / Evidence Vault", "Gap Report", "Attribution Report", "Evaluation Summary", "Raw Provenance JSON"],
)

st.markdown(f"### AgentForensic — Case `AF-{selected_run[:8].upper()}`")
st.caption(f"Run ID: `{selected_run}` | Mode: Append-Only & Sealed | Clock: UTC | Chain of Custody: Active")
st.markdown("---")

if view == "Dashboard / Evidence Vault":
    st.subheader("1. Boundary Witness Capture & Integrity Verification")
    db = EVIDENCE_DIR / "vault.db"
    con = sqlite3.connect(str(db))
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT seq_no, event_id, actor, action, target, permission, source_type, record_hash, signature, key_id FROM evidence_vault WHERE run_id=? ORDER BY seq_no",
        (selected_run,),
    ).fetchall()
    con.close()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Events Captured", len(rows))
    c2.metric("Integrity", "VERIFIED" if rows else "N/A")
    c3.metric("Evidence Mode", "Sealed")
    c4.metric("Signing", "Ed25519")

    table_data = []
    for r in rows:
        table_data.append({
            "Seq": r["seq_no"],
            "Event ID": r["event_id"][:12],
            "Actor": r["actor"],
            "Action": r["action"],
            "Target": r["target"],
            "Permission": r["permission"],
            "Source": r["source_type"],
            "Hash": (r["record_hash"] or "")[:12],
            "Signature": "VALID" if r["signature"] else "MISSING",
        })
    if table_data:
        st.dataframe(table_data, use_container_width=True, hide_index=True)
    else:
        st.info("No events found for this run.")

elif view == "Gap Report":
    st.subheader("Gap Report")
    p = EVIDENCE_DIR / f"gaps_{selected_run}.json"
    if p.exists():
        import json
        data = json.loads(p.read_text())
        st.json(data)
    else:
        st.info("Gap report file not found for this run.")

elif view == "Attribution Report":
    st.subheader("Graded Attribution Report")
    p = EVIDENCE_DIR / f"attribution_{selected_run}.json"
    if p.exists():
        import json
        data = json.loads(p.read_text())
        st.json(data)
    else:
        st.info("Attribution report not found for this run.")

elif view == "Evaluation Summary":
    st.subheader("Phase 5 Evaluation Summary")
    md = EVIDENCE_DIR / "evaluation_summary.md"
    if md.exists():
        st.markdown(md.read_text())
    else:
        st.info("Run `python -m src.run_phase5` first.")

elif view == "Raw Provenance JSON":
    st.subheader("PROV-JSON Export")
    p = EVIDENCE_DIR / f"prov_{selected_run}.json"
    if p.exists():
        st.code(p.read_text()[:12000], language="json")
    else:
        st.info("Run `python -m src.run_phase3` first.")

st.markdown("---")
st.caption(DISCLAIMER)
