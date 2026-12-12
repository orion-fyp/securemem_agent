"""Run reproducible SecureMem synthetic policy experiments from PowerShell."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluator import CONFIGS, DEFAULT_SEEDS, run_evaluation
from security import Configuration


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=list(DEFAULT_SEEDS))
    parser.add_argument(
        "--configurations", nargs="+", choices=[config.name for config in CONFIGS],
        default=[config.name for config in CONFIGS],
    )
    args = parser.parse_args()
    selected = [Configuration[name] for name in args.configurations]
    summary, _ = run_evaluation(seeds=args.seeds, configurations=selected)
    print(f"Completed {len(selected)} configurations × {len(set(args.seeds))} seeds.")
    print("Summary statistics:")
    for row in summary:
        print(row)
    print("Detailed outputs saved under results/.")


if __name__ == "__main__":
    main()
