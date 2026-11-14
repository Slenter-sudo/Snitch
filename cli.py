import argparse
import sys


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Snitch (AuthMatrix MVP) - Автоматичний пошук вразливостей BOLA/BFLA"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    subparsers.required = True

    run_parser = subparsers.add_parser("run", help="Run authorization check")
    run_parser.add_argument("--repo", required=True, help="Path to the target repository")
    run_parser.add_argument("--url", required=True, help="URL of the running application")
    return parser


def main() -> None:
    """Entry point for the CLI."""
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()
    if args.command == "run":
        print("Initialization")
        print(f"Target repository: {args.repo}")
        print(f"Application URL: {args.url}")


if __name__ == "__main__":
    main()
