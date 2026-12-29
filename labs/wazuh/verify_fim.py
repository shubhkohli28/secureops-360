"""Verify lifecycle evidence against the known lab file, without reading real user data."""
import json
from hashlib import sha256
from pathlib import Path


def verify(events):
    events = list(events)
    chain = [(item["syscheck"]["event"], str(item["rule"]["id"])) for item in events]
    if chain != [("added", "554"), ("modified", "550"), ("deleted", "553")]:
        raise ValueError(f"Unexpected file lifecycle {chain}")
    for item in events:
        if item["syscheck"]["path"] != "/secureops-watch/policy.txt":
            raise ValueError("Unrelated path")
    before = sha256(b"owner=blue\n").hexdigest()
    after = sha256(b"owner=blue\nreview=required\n").hexdigest()
    update = events[1]["syscheck"]
    if (update["sha256_before"], update["sha256_after"]) != (before, after):
        raise ValueError("Hash transition does not match the controlled change")
    print("FIM verified creation, modification, SHA-256 transition and deletion.")


if __name__ == "__main__":
    with (Path(__file__).parent / "results/fim.jsonl").open() as stream:
        verify(map(json.loads, stream))
