# 04-transferfacts

Offline Accept-time facts: `transferfacts.Parse` + a local policy-deny mock (no Host).

| File | Role |
| --- | --- |
| `parse_smoke.go` | FACTS-0 parse demos |
| `policy_deny.go` | max-amount / require-memo mock |
| `main.go` | entrypoint |

```bash
cd examples/04-transferfacts
go run .
```

Real Accept-path `HostPolicy` is in [`07-inspect-policy`](../07-inspect-policy/).
