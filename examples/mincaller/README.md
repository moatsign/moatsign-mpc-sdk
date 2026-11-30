# mincaller

Minimal external Host + CLI for MoatSign MPC SDK.

- Persists wallets/ops under `-work-dir` (`host-state.json`)
- Orchestrates DKG/sign via public `nodewire.Coordinate` only
- `-mode full` then `-mode resume` proves restart retrieval by operation id

See [`docs/en/external-caller-integration.md`](../../docs/en/external-caller-integration.md)
(Chinese: [`docs/zh-CN/外部调用方接入.md`](../../docs/zh-CN/外部调用方接入.md)).
