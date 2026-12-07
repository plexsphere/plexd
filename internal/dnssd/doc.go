// Package dnssd finds uplink Nodes with DNS-SD (RFC 6763) and answers for
// the uplink Node plexd serves. Both sides use the service type
// _plexd-uplink._tcp, whose records name an instance's node id, listener
// port, fingerprint and control-plane hint.
//
// Discovery browses the host's search domains in the site's DNS for the
// service's PTR, SRV and TXT records, and asks for them on the local links
// with mDNS (RFC 6762). The control-plane client tries the uplink Nodes it
// finds after every route its configuration or the control plane names.
// Answering is the other half: a serving uplink Node answers the mDNS
// queries for itself on its links, never inside the mesh.
//
// The package supplies paths, never trust. A record comes from the network,
// so the client dials a discovered route through the uplink dial, which
// checks the listener's key against the record's fingerprint and verifies
// the control plane's TLS handshake inside the tunnel as on a direct
// connection. A forged record therefore costs one dial.
package dnssd
