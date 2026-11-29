"""Quick live check against a running app:

    python -m provisioner --url http://127.0.0.1:8000

Prints the created users and their planted invoices (tokens masked),
and saves the owner <-> invoice id <-> secret map to output/seed.json.
"""

import argparse

import httpx

from provisioner.core import ProvisionError, masked, provision, write_seed_json


def main() -> int:
    parser = argparse.ArgumentParser(description="Create Snitch test users in a running app")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--admin-email", default=None)
    parser.add_argument("--admin-password", default=None)
    parser.add_argument(
        "--tokens",
        nargs="+",
        action="extend",
        default=None,
        metavar="ROLE=TOKEN",
        help="Skip signup/login and use pre-issued tokens (e.g. --tokens userA=xxx userB=yyy)",
    )
    parser.add_argument(
        "--tokens-file",
        default=None,
        help="Path to a JSON or KEY=VALUE file with pre-issued tokens",
    )
    parser.add_argument("--seed-out", default="output/seed.json", help="where to save the seed map")
    args = parser.parse_args()

    try:
        with httpx.Client(base_url=args.url, timeout=10) as client:
            session = provision(
                client,
                args.admin_email,
                args.admin_password,
                tokens=args.tokens,
                tokens_file=args.tokens_file,
            )
    except (httpx.HTTPError, ProvisionError) as exc:
        print(f"Provisioning failed: {exc}")
        return 1

    print(f"Run {session.run_id}")
    for role, acc in session.accounts.items():
        print(f"  {role:6} {acc.email:40} id={acc.user_id} token={masked(acc.token)}")
    for seed in session.seeds:
        print(f"  planted Invoice id={seed.id} owner={seed.owner_role} secret={seed.secret}")
    write_seed_json(session, args.seed_out)
    print(f"Seed map saved to {args.seed_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
