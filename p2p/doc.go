// Package p2p provides shared libp2p dial/listen helpers and length-prefixed
// control-frame I/O used by both MoatSign MPC nodes and the coordinating SDK.
//
// This package depends only on libp2p and the sibling protocol package. It must
// not import the SDK client root or any node-private engines.
package p2p
