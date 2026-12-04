.PHONY: digest-selfcheck digest-selfcheck-local

# Acceptance is this module only. GOWORK=off so a local go.work cannot
# pull the node tree back in.
GO ?= go

# H-C: ctrlauth digest golden + sync with 07 ctrlwire (sibling or MOATSIGN_*).
# Changing DigestForSign / testdata/ctrlauth/v1 must update 07 and 08 together.
# 08 does not import 07.
digest-selfcheck:
	bash ../scripts/sync-ctrl-digest-check.sh
	$(MAKE) digest-selfcheck-local

digest-selfcheck-local:
	GOWORK=off $(GO) test -count=1 ./nodewire/
