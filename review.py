"""Review a CSV inventory of privileged access grants."""
import argparse
import csv
import json
import sys
from datetime import date
from pathlib import Path

FIELDS = (
    "grant_id", "principal", "resource", "owner", "account_status",
    "grant_status", "expires_on", "last_used_on",
)


def parse_date(value):
    return date.fromisoformat(value) if value else None


def review(inventory, as_of, stale_days):
    reader = csv.DictReader(inventory, strict=True)
    headers = reader.fieldnames or []
    if len(headers) != len(set(headers)) or not set(FIELDS).issubset(headers):
        raise ValueError("CSV must include each required column exactly once.")
    findings = []
    seen = set()
    for raw in reader:
        if None in raw or any(value is None for value in raw.values()):
            raise ValueError(f"Line {reader.line_num}: unexpected number of columns.")
        row = {key: raw[key].strip() for key in FIELDS}
        grant_id = row["grant_id"]
        try:
            if not all(row[key] for key in ("grant_id", "principal", "resource")):
                raise ValueError("grant ID, principal and resource are required")
            if grant_id in seen:
                raise ValueError(f"duplicate grant ID {grant_id}")
            seen.add(grant_id)
            if row["account_status"] not in {"active", "disabled"}:
                raise ValueError("account status must be active or disabled")
            if row["grant_status"] not in {"active", "revoked"}:
                raise ValueError("grant status must be active or revoked")
            expires = parse_date(row["expires_on"])
            last_used = parse_date(row["last_used_on"])
            if last_used and last_used > as_of:
                raise ValueError("last use cannot be after the review date")
        except ValueError as error:
            raise ValueError(f"Line {reader.line_num}: {error}") from error
        if row["grant_status"] == "revoked":
            continue

        rules = [
            (row["account_status"] == "disabled", "high", "DISABLED_ACCOUNT",
             "Confirm offboarding and remove the residual grant."),
            (expires is not None and expires <= as_of, "high", "EXPIRED_GRANT",
             "Verify downstream access was removed and reconcile the inventory."),
            (expires is None, "medium", "NO_EXPIRY",
             "Require an expiry date or document an approved exception."),
            (not row["owner"], "medium", "MISSING_OWNER",
             "Assign an accountable owner to recertify the grant."),
            (last_used is not None and (as_of - last_used).days >= stale_days,
             "medium", "STALE_GRANT", "Ask the owner to confirm continued need."),
            (last_used is None, "review", "NO_USAGE_EVIDENCE",
             "Check the source logs before deciding whether to remove access."),
        ]
        for matched, severity, code, action in rules:
            if matched:
                findings.append({
                    "grant_id": grant_id, "principal": row["principal"],
                    "resource": row["resource"], "severity": severity,
                    "rule": code, "recommended_action": action,
                })
    rank = {"high": 0, "medium": 1, "review": 2}
    findings.sort(key=lambda item: (rank[item["severity"]], item["grant_id"], item["rule"]))
    return {"as_of": as_of.isoformat(), "grants_reviewed": len(seen), "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--as-of", type=date.fromisoformat, required=True)
    parser.add_argument("--stale-days", type=int, default=90)
    args = parser.parse_args()
    if args.stale_days < 1:
        parser.error("--stale-days must be positive")
    try:
        with args.inventory.open(encoding="utf-8-sig", newline="") as inventory:
            report = review(inventory, args.as_of, args.stale_days)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Review failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
