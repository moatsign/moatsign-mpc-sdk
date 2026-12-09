# Security

## Secrets and logging

- Do not log, print, or persist key shares, SLIP-0010 root shares (`Slip10RootShares`), child seeds, storage keys, or libp2p identity private keys.
- A storage key is 32 bytes and seals the on-disk identity. Treat the storage key file and the sealed identity file as secrets (file mode `0600`). Never commit them to version control.
- `slip10mpc.ChildSeed` is a 32-byte private seed. Wipe it after use (for example with `ZeroBytes` or equivalent) so it does not remain in memory longer than necessary.
- Examples and tests use fixtures only. They are not production keys and must not be used to hold or receive mainnet funds.

## Reporting vulnerabilities

If you find a security issue, report it to the maintainer who provided you this source. Do not discuss sensitive details in public channels until you have coordinated a response.