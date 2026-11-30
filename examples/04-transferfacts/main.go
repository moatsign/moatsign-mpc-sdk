// Catalog slot 04 entrypoint — Accept-time transfer facts demos.
//
// Run: go run .
package main

import "log"

func main() {
	if err := runParseSmoke(); err != nil {
		log.Fatalf("parse-smoke: %v", err)
	}
	if err := runPolicyDeny(); err != nil {
		log.Fatalf("policy-deny: %v", err)
	}
}
