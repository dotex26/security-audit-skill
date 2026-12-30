# Report template

Keep the headings. Drop a section only if it is empty, except "Not checked", which always stays.

```markdown
# Security audit: <project>
Date · Mode · Commit <hash> · Models used: <what ran on which>

## Verdict
<2–3 plain sentences: how safe is it, the single worst problem, the first thing to do.>

| Critical | High | Medium | Low |
|---|---|---|---|
| n | n | n | n |

## Fix in this order
1. <finding ID, one line, rough effort S/M/L>

## Findings
### F1 · Critical · Confirmed · <title>
- **Check:** #n
- **Where:** path/file.ts:line (also: same pattern in …)
- **What can happen:** <plain language, for this business>
- **How:** <attacker steps, starting from what access>
- **Evidence:** <code path traced, or test and response; no secret values>
- **Fix:** <specific change, naming the helper to use>
- **Re-test:** <exact step that must fail, and the normal action that must still work>
- **Status:** Open

## Attack chains
<F2 + F5 → result; cheapest link to break>

## 27-point checklist
| # | Check | Status | Evidence / finding |
|---|---|---|---|
<all 27 rows: Pass / Fail / Partial / N/A / Not checked>

## Advanced checks (28–36)
<same table>

## Looked bad, is fine
<lead → why it is safe>

## Owner actions
<key rotation, server settings: numbered steps>

## Not checked
<what, why, how to check it; coverage numbers such as "read 140 of 506 routes">
```
