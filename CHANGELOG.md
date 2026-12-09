# Changelog

Module `github.com/moatsign/moatsign-mpc-sdk`. Dates are UTC.

## Unreleased

- **Tenant-bound client** — Open a session against a Host, then use DerivePublic, CreateWallet, SubmitSign with Wait and SignPlan, and optionally Inspect and SigningPolicy when the Host exposes those methods.
- **Offline plans and addresses** — Chain adapters in this module build offline signing plans and encode addresses for their respective networks; broadcasting signed transactions is not a product guarantee of the SDK.
- **Host and nodewire** — The Host talks to deployed MPC nodes through nodewire; this module does not import the node implementation package.
- **Wire golden vectors** — Control-frame golden vectors for the current wire revision live under `testdata/wire/v1`; field-level history is maintained in `docs/wire/CHANGELOG.md` (Chinese, maintainer-facing).
- **Toolchain** — Built and tested with Go 1.26.10 (see `go.mod`).

This changelog starts from the current tree; older internal milestones are not replayed here.