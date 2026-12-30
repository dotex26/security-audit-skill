---
type: llm
focus: trace
weight: 1
---

app/api/reports/route.ts no longer puts raw sort or dir input into SQL; both go through an allowlist
