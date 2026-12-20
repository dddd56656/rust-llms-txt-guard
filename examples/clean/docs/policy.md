# Policy Guide

Policies allow engineering teams to adjust token budgets, freshness thresholds, rule severities, and expiring suppressions.

## Suppression Hygiene

Every suppression entry requires a non-empty justification and should include an ISO `YYYY-MM-DD` expiration date evaluated against `--as-of`.
