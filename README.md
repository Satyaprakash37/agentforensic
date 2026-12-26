# AGENTFORENSIC

Deterministic forensic readiness, independent boundary witnessing, tamper-evident evidence vault, provenance reconstruction, evidence-gap detection, and graded attribution for autonomous multi-agent AI workflows.

## Why
AI agents can delete production data, fabricate status reports, or disable oversight — and agent-generated logs cannot be trusted because the agent itself controls them. AGENTFORENSIC captures boundary events outside the agent, seals them with a SHA-256 hash chain + Ed25519 signatures, and grades involvement without overclaiming legal responsibility.

## Run Backend (Phases 1–5)
```bash
python -m src.run_phase1
python -m src.run_phase2
python -m src.run_phase3
python -m src.run_phase4
python -m src.run_phase5
python -m pytest tests/ -v

