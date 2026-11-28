import argparse
import os
import sys

import httpx

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from engine.core import run_engine
from extractor.parser import extract_from_repo
from inference.agent import InferenceError, infer_intended_matrix
from provisioner.core import ProvisionError


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Snitch - automatic BOLA/BFLA authorization testing for APIs"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    subparsers.required = True

    run_parser = subparsers.add_parser("run", help="Run authorization check")
    run_parser.add_argument("--repo", required=True, help="Path to the target repository")
    run_parser.add_argument("--url", required=True, help="URL of the running application")
    run_parser.add_argument(
        "--output",
        default="output",
        help="Directory for scan output files (default: output)",
    )
    run_parser.add_argument(
        "--admin-email",
        default=None,
        help="Optional admin email for testing admin-only cells",
    )
    run_parser.add_argument(
        "--admin-password",
        default=None,
        help="Optional admin password for testing admin-only cells",
    )
    return parser


def main() -> None:
    """Entry point for the CLI."""
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()
    if args.command == "run":
        os.makedirs(args.output, exist_ok=True)
        print("Initialization")
        print(f"Target repository: {args.repo}")
        print(f"Application URL: {args.url}")
        print(f"Output directory: {args.output}")

        facts_path = os.path.join(args.output, "facts.json")
        matrix_path = os.path.join(args.output, "intended_matrix.json")
        results_path = os.path.join(args.output, "results.json")

        extract_from_repo(args.repo, output_file=facts_path)
        try:
            infer_intended_matrix(facts_path, output_file=matrix_path)
            results = run_engine(
                output_file=results_path,
                base_url=args.url,
                admin_email=args.admin_email,
                admin_password=args.admin_password,
                repo_path=args.repo,
                facts_file=facts_path,
                matrix_file=matrix_path,
            )
        except (InferenceError, ProvisionError, RuntimeError, httpx.HTTPError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

        breaches = sum(1 for item in results if item["breach"])
        print(f"Done: {len(results)} cells checked, {breaches} breaches written to {results_path}")


if __name__ == "__main__":
    main()
