# AGENTFORENSIC — Project Context (STRICT RULES)

## Goal
Deterministic forensic readiness & attribution tool for multi-agent AI workflows.
NOT a trained AI, NOT an LLM-based investigator, NOT a chatbot.

## Hard Constraints
1. NO OpenAI/Anthropic/LangChain/real LLM API calls in evidence capture or attribution.
2. All agents are deterministic mock Python functions.
3. Evidence capture must happen at BOUNDARY GATEWAYS (ToolGateway, OrchestratorBus, PermissionService), not inside agent internal functions.
4. Every event must include: seq_no, event_id, run_id, correlation_id, parent_event_id, timestamp_utc, source_boundary, source_type, actor, action, target, permission, input_hash, output_hash, status.
5. Hash inputs/outputs using canonical JSON + SHA-256.
6. source_type must distinguish "independent_boundary_witness" vs "agent_self_report".
7. Phase 1 only: raw append-only JSONL capture. Hash chain/signature/DB in Phase 2.
8. Legal/admissibility claims forbidden. Technical grade != legal responsibility.

## Coding Style
- Python 3.10+
- Type hints, docstrings, small testable functions
- No over-engineering, no frameworks unless explicitly requested
