import argparse
import json
import os
import sys
import time
import webbrowser

# Checked before anything else is imported: on Python 3.9 (the python3 that comes with
# macOS) the imports below fail with a confusing TypeError.
if sys.version_info < (3, 10):
    sys.exit(
        f"Snitch needs Python 3.10 or newer, but this is Python {sys.version.split()[0]}.\n"
        "Install a newer Python (python.org or Homebrew), then recreate the environment:\n"
        "  python3.12 -m venv .venv   (Windows: py -3.12 -m venv .venv)"
    )

import httpx

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from engine.core import load_intended_matrix, preflight, run_engine
from engine.live import DEFAULT_LIVE_PORT, DEFAULT_PACE, LiveFeed, LiveServer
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
    run_parser.add_argument(
        "--tokens",
        nargs="+",
        action="extend",
        default=None,
        metavar="ROLE=TOKEN",
        help=(
            "Skip signup/login and use pre-issued tokens "
            "(e.g. --tokens userA=xxx userB=yyy; or set SNITCH_TOKENS)"
        ),
    )
    run_parser.add_argument(
        "--tokens-file",
        default=None,
        help="Path to a JSON or KEY=VALUE file with pre-issued tokens",
    )
    run_parser.add_argument(
        "--matrix",
        default=None,
        metavar="PATH",
        help=(
            "Use a saved intended_matrix.json instead of asking the LLM "
            "(same answers every run, no LLM wait; good for a live demo)"
        ),
    )
    run_parser.add_argument(
        "--live",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Show the matrix filling up live in the browser while the scan runs. "
            "On by default when run in a terminal; --no-live for scripts and CI."
        ),
    )
    run_parser.add_argument(
        "--live-port",
        type=int,
        default=DEFAULT_LIVE_PORT,
        help=f"Port for the live page on 127.0.0.1 (default: {DEFAULT_LIVE_PORT})",
    )
    run_parser.add_argument(
        "--pace",
        type=float,
        default=DEFAULT_PACE,
        help=f"Seconds between cells on the live page (default: {DEFAULT_PACE}; 0 = real speed)",
    )
    run_parser.add_argument(
        "--open",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Live mode: open the live page in the default browser (default: on; --no-open to skip)",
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
        if wants_live(args):
            run_live(args)
        else:
            run_scan(args)


def wants_live(args: argparse.Namespace) -> bool:
    """--live / --no-live if given; otherwise live when a person runs it in a terminal."""
    if args.live is not None:
        return args.live
    return sys.stdout.isatty() and sys.stdin.isatty()


def run_scan(args: argparse.Namespace, feed: LiveFeed | None = None) -> bool:
    """One scan: code -> facts.json -> intended_matrix.json -> results.json. True if it worked."""

    def status(text: str) -> None:
        if feed is not None:
            feed.publish({"type": "status", "text": text})

    os.makedirs(args.output, exist_ok=True)
    print("Initialization")
    print(f"Target repository: {args.repo}")
    print(f"Application URL: {args.url}")
    print(f"Output directory: {args.output}")

    facts_path = os.path.join(args.output, "facts.json")
    matrix_path = os.path.join(args.output, "intended_matrix.json")
    results_path = os.path.join(args.output, "results.json")

    try:
        # Before the LLM (slow, and it costs tokens): can the saved matrix be read, is the
        # app there, are the tokens sane?
        status("Checking the app and the tokens")
        if args.matrix:
            load_intended_matrix(args.matrix)  # readable and well formed (checked against the code later)
        preflight(
            args.url,
            tokens=args.tokens,
            tokens_file=args.tokens_file,
            repo_path=args.repo,
            admin_email=args.admin_email,
            admin_password=args.admin_password,
        )
        status("Reading the code")
        extract_from_repo(args.repo, output_file=facts_path)
        if args.matrix:
            status("Using the saved matrix of who should be allowed to do what")
            use_saved_matrix(args.matrix, facts_path, matrix_path)
        else:
            status("Deciding who should be allowed to do what")
            infer_intended_matrix(facts_path, output_file=matrix_path)
        results = run_engine(
            output_file=results_path,
            base_url=args.url,
            admin_email=args.admin_email,
            admin_password=args.admin_password,
            tokens=args.tokens,
            tokens_file=args.tokens_file,
            repo_path=args.repo,
            facts_file=facts_path,
            matrix_file=matrix_path,
            on_event=feed.publish if feed is not None else None,
        )
    except (InferenceError, ProvisionError, RuntimeError, httpx.HTTPError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if feed is None:
            sys.exit(1)
        feed.publish({"type": "error", "message": str(exc)})
        return False

    breaches = sum(1 for item in results if item["breach"])
    print(f"Done: {len(results)} cells checked, {breaches} breaches written to {results_path}")
    return True


def use_saved_matrix(saved_path: str, facts_path: str, matrix_path: str) -> None:
    """Check a saved intended_matrix.json against this scan's facts.json and use it."""
    with open(facts_path, "r", encoding="utf-8") as f:
        facts = json.load(f)
    cells = load_intended_matrix(saved_path, facts=facts)  # every row of the code, real routes
    with open(matrix_path, "w", encoding="utf-8") as f:
        json.dump(cells, f, indent=4, ensure_ascii=False)
    print(f"Inference: saved matrix {saved_path} ({len(cells)} cells)")


def run_live(args: argparse.Namespace) -> None:
    """Start the live page, wait until it is open, run the scan, keep the page up."""
    feed = LiveFeed(pace=max(args.pace, 0.0))
    server = LiveServer(feed, output_dir=os.path.abspath(args.output), port=args.live_port)
    try:
        server.start()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    ok = False
    print(f"Live page: {server.url}")
    if args.open:
        webbrowser.open(server.url)
    try:
        print("Waiting for the live page to open... (Ctrl+C to stop, --no-live to skip the page)")
        while not feed.wait_for_page(timeout=0.5):
            pass
        ok = run_scan(args, feed)
        feed.wait_until_shown()
        print(f"Live page stays open at {server.url} (Ctrl+C to stop)")
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping the live page.")
    finally:
        server.stop()
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
