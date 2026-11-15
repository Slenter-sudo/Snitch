"""Quick live check against a running app:

    python -m provisioner --url http://127.0.0.1:8000

Prints the created users and the planted invoice. Tokens are masked.
"""

import argparse

import httpx

from provisioner.core import ProvisionError, masked, provision


def main() -> int:
    parser = argparse.ArgumentParser(description="Create Snitch test users in a running app")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--admin-email", default=None)
    parser.add_argument("--admin-password", default=None)
    args = parser.parse_args()

    try:
        with httpx.Client(base_url=args.url, timeout=10) as client:
            session = provision(client, args.admin_email, args.admin_password)
    except (httpx.HTTPError, ProvisionError) as exc:
        print(f"Provisioning failed: {exc}")
        return 1

    print(f"Run {session.run_id}")
    for role, acc in session.accounts.items():
        print(f"  {role:6} {acc.email:40} id={acc.user_id} token={masked(acc.token)}")
    inv = session.objects["Invoice"]
    print(f"  planted Invoice id={inv.id} owner={inv.owner_role} secret={inv.secret}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
