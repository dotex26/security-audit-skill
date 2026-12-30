# security-audit

A Claude Code skill that audits, fixes and re-tests the security of any application you own.

- 27-point checklist plus 9 advanced checks (access to other users' data, tenant isolation, token lifecycle, attack chains and more)
- Guides for Node, PHP, Python, Java/Kotlin, C#, Go, Ruby, mobile, desktop and serverless apps
- Routes work to Haiku, Sonnet or Opus by difficulty
- A read-only scanner with no dependencies; it never writes out secret values

See an [example report](examples/clinic-booking-report.md), written by the skill for the practice clinic app in `evals/`.

## Install

```bash
git clone https://github.com/dotex26/security-audit-skill ~/.claude/skills/security-audit
```

Then, in any project, type `/security-audit` or ask "is my app safe?". Update with `git pull` in that folder.

## Scanner on its own

Needs Node 18+ and git.

```bash
node ~/.claude/skills/security-audit/scripts/scan.mjs <project> --history
```

Results go to `<project>/.security-audit/`. They are leads to check, not confirmed problems.

## Tests

```bash
node --test tests/scan.test.mjs
```

`tests/samples/` holds one small file per framework for the scanner. `evals/` holds small practice apps that are **vulnerable on purpose**. Don't deploy them. The passwords and keys in them are made up.

Only audit systems you own or have permission to test.

## Licence

[MIT](LICENSE)
