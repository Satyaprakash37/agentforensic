"""One-command runner for AGENTFORENSIC backend + FastAPI."""
from __future__ import annotations

import argparse
import subprocess
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="AGENTFORENSIC launcher")
    parser.add_argument("--api", action="store_true", help="Start FastAPI server on :8000")
    parser.add_argument("--pipeline", action="store_true", help="Run Phases 1-5 end-to-end")
    args = parser.parse_args()

    if args.pipeline:
        for mod in ("src.run_phase1", "src.run_phase2", "src.run_phase3", "src.run_phase4", "src.run_phase5"):
            print(f"\n=== Running {mod} ===")
            subprocess.run([sys.executable, "-m", mod], check=True)

    if args.api:
        subprocess.run([sys.executable, "-m", "uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8765", "--reload"])


if __name__ == "__main__":
    main()
