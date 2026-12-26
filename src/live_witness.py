"""Real-world client SDK to send boundary events to AGENTFORENSIC API or local logger."""
from __future__ import annotations

import hashlib
import json
import urllib.request
from functools import wraps
from typing import Any, Callable


def _default_post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def witness_tool(
    run_id: str,
    source_boundary: str,
    actor: str,
    action: str,
    target: str,
    permission: str = "not_applicable",
    api_url: str = "http://localhost:8000/api/witness/event",
) -> Callable:
    """Decorator for real tool functions/API wrappers to emit sealed forensic events."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            output = func(*args, **kwargs)
            payload = {
                "run_id": run_id,
                "source_boundary": source_boundary,
                "actor": actor,
                "action": action,
                "target": target,
                "permission": permission,
                "input_payload": {"args": str(args), "kwargs": str(kwargs)},
                "output_payload": output,
                "status": "success",
            }
            try:
                _default_post(api_url, payload)
            except Exception as exc:
                print(f"[AGENTFORENSIC WARNING] Could not send witness event: {exc}")
            return output
        return wrapper
    return decorator
