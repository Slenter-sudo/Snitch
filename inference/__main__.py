"""Infer intended_matrix.json from facts.json:

    python -m inference --facts output/facts.json --output output/intended_matrix.json
"""

import argparse
import sys

from inference.agent import InferenceError, infer_intended_matrix


def main() -> int:
    parser = argparse.ArgumentParser(description="Infer intended authorization matrix from facts.json")
    parser.add_argument("--facts", default="output/facts.json", help="Path to extractor facts.json")
    parser.add_argument(
        "--output",
        default="output/intended_matrix.json",
        help="Path to write intended_matrix.json",
    )
    parser.add_argument("--model", default=None, help="LLM model name (default: gpt-4o-mini)")
    parser.add_argument(
        "--require-llm",
        action="store_true",
        help="Fail instead of using deterministic fallback when no API key is set",
    )
    args = parser.parse_args()

    try:
        cells = infer_intended_matrix(
            args.facts,
            output_file=args.output,
            model=args.model,
            require_llm=args.require_llm,
        )
    except InferenceError as exc:
        print(f"Inference failed: {exc}", file=sys.stderr)
        return 1

    print(f"Inferred {len(cells)} intended matrix cells into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
