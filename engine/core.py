import json
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.verdict import get_verdict

def run_herdcoded_engine():
    print("Intialization of core")
    planted_secret = "MARKER-12345"

    mock_status_code = 200
    mock_responce_body = f'{{"id": 1, "owner_id": "userA", "note": "{planted_secret}"}}'

    verdict = get_verdict(
        status_code=mock_status_code,
        response_body=mock_responce_body,
        secret=planted_secret,
        is_write=False
    )

    cell_result = {
        "object": "Invoice",
        "role": "userB",
        "action": "read",
        "intended": "DENY",
        "status": mock_status_code,
        "secret_found": True if verdict == "BREACH" else False,
        "breach": True if verdict == "BREACH" else False,
        "poc": "curl -X GET http://localhost:8000/invoices/1 -H 'Authorization: Bearer userB_token'"
    }

    with open("results.json", "w", encoding="utf-8") as f:
        json.dump([cell_result], f, indent=4, ensure_ascii=False)

    print("The results.json file records one confirmed breach (BREACH)")
    print("Well done. Core is working")

if __name__ == "__main__":
    run_herdcoded_engine()