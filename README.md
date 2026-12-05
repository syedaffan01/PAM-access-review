# PAM Access Review

A read-only Python CLI for reviewing privileged grants from a CSV inventory. It produces prioritized findings a PAM analyst can use during access recertification or offboarding.

## Run the demo

Requires Python 3.8+ and the standard library.

```bash
python3 review.py examples/grants.csv --as-of 2026-12-06
python3 -m unittest discover -s tests -v
```

The demo reviews four grants and returns six findings. For example, `G-102` belongs to a disabled account and still appears active after its expiry date. Start by confirming that downstream access was removed. The absence of usage data on `G-103` calls for checking the source logs before drawing a conclusion.

## Input contract

Use the header in `examples/grants.csv` as a template.

| Column | Meaning |
|---|---|
| grant_id | Unique identifier for the grant |
| principal, resource | Account and system covered by the grant |
| owner | Accountable team or person. Blank triggers review |
| account_status | active or disabled |
| grant_status | active or revoked |
| expires_on | YYYY-MM-DD. Blank means no recorded expiry. The grant is due to expire at the start of this date |
| last_used_on | YYYY-MM-DD. Blank means no usage evidence in the export |

Revoked grants are validated and counted. Only active grants generate findings. The stale-use threshold defaults to 90 days and can be changed with `--stale-days`. Pass the date of the review with `--as-of` to reproduce results. Malformed input yields exit code 2 and no report. A successful review exits 0 even when findings exist.

The sample data is synthetic. To review an authorized export from a PAM platform, map its fields to this schema locally. The tool reads the snapshot only. Verify the effective access in the source system before acting on a finding.
