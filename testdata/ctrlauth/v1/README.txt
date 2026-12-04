testdata/ctrlauth/v1 — copy of the CA-1 digest fixtures.

Authority: 07 testdata/ctrlauth/v1/ (moatsign-mpc). The .json and .digest.hex
files in this directory must stay byte-identical with that tree. This README
is 08-only.

08 does not import 07. nodewire.DigestForSign is the duplicated algorithm
(D-Indep). These fixtures are not a wire-frame re-pin; testdata/wire/v1 is
unchanged until CA-3.

Any change to DigestForSign or these fixtures must land in 07 and 08 together;
run workspace `make digest-selfcheck` (or `../scripts/sync-ctrl-digest-check.sh`
plus bilateral `go test`) before merge. One-sided edits break Host/Node ctrlauth.
