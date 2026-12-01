// Package p2p is the Host-client libp2p dial/listen helper and length-prefixed
// control-frame I/O. The authoritative contract is 07 docs/wire. The node
// implementation lives in the 07 node repository. Nodes do not import this package.
//
// This package depends only on libp2p and the sibling protocol package. It must
// not import the SDK client root or any node-private engines.
package p2p
