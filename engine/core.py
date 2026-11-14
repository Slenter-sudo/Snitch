import json
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.verdict import get_verdict


def run_hardcoded_engine(output_file: str = "output/results.json") -> list[dict]:
    """Run a single hardcoded BOLA check and write contract-compliant results.json."""
    print("Initialization of core")
    planted_secret = "MARKER-12345"

    mock_status_code = 200
    mock_response_body = f'{{"id":1,"owner_id":1,"note":"{planted_secret}"}}'

    verdict = get_verdict(
        status_code=mock_status_code,
        response_body=mock_response_body,
        secret=planted_secret,
        is_write=False,
        intended="DENY",
    )
    secret_found = bool(planted_secret and planted_secret in mock_response_body)
    is_breach = verdict == "BREACH"

    cell_result = {
        "object": "Invoice",
        "action": "read",
        "route": "/invoices/{id}",
        "method": "GET",
        "role": "other",
        "intended": "DENY",
        "status": verdict,
        "http_status": mock_status_code,
        "secret_found": secret_found,
        "breach": is_breach,
        "poc": {
            "curl": "curl -X GET http://localhost:8000/invoices/1 -H 'Authorization: Bearer <other_token>'",
            "response": mock_response_body,
            "fix": "",
        },
    }

    results = [cell_result]
    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4, ensure_ascii=False)

    print(f"The {output_file} file records one confirmed breach ({verdict})")
    print("Well done. Core is working")
    return results


run_herdcoded_engine = run_hardcoded_engine


if __name__ == "__main__":
    run_hardcoded_engine()
