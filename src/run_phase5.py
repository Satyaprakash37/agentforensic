"""Execute the deterministic Phase 5 scenario evaluation."""

from __future__ import annotations

from src.evaluation.runner import format_summary_table, run_all_scenarios


def main() -> None:
    """Run all scenarios and print aggregate results and output paths."""
    results = run_all_scenarios()
    print(format_summary_table(results))
    print(f"Results: {results['output_paths']['evaluation_results']}")
    print(f"Summary: {results['output_paths']['evaluation_summary']}")


if __name__ == "__main__":
    main()
