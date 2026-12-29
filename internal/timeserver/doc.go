// Package timeserver answers NTP queries (RFC 5905) on UDP port 123 with
// the time of the NTP servers the control plane delivers.
//
// It asks each server of the list, follows one of them and keeps an
// estimate of the time from its answers. The estimate runs on a clock no
// time client adjusts: the time client of the host steers the system clock
// by plexd's answers, so an estimate on the system clock would follow
// itself. The package sets no clock and relays no query.
//
// Programs of the host find the time server at 127.0.0.1 while a list is in
// force. While the control plane marks the Node as a time server, it answers
// on every other address of the host too. Without an estimate it trusts, it
// answers as an unsynchronised server, which a client does not follow.
package timeserver
