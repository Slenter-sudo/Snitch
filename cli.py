import argparse
import sys

def main():
    parser = argparse.ArgumentParser(description="AuthMatrix MVP - Автоматичний пошук вразливостей BOLA/BFLA")
    subparser = parser.add_subparsers(dest="command", help="Available commands")
    subparser.required = True

    run_parser = subparser.add_parser("run", help="Run authorization check")
    run_parser.add_argument("--repo", required=True, help="Path to the target repository")
    run_parser.add_argument("--url", required=True, help="URL of the running application")
    args = parser.parse_args()

    if args.command == "run":
        print("Initialization")
        print(f"Target repository: {args.repo}")
        print(f"Application URL: {args.url}")

if __name__ == "__main__":
    if len(sys.argv) == 1:
        parser = argparse.ArgumentParser(description="AuthMatrix MVP - Автоматичний пошук вразливостей BOLA/BFLA")
        parser.print_help(sys.stderr)
        sys.exit(1)
    main()
