//go:build !darwin && !windows

package main

// On Linux the operating system's encoders, VA-API, NVENC and Intel VPL,
// are libraries reached through dlopen, which makes the binary dynamic.
// They fail the build gate, so no os-h264 candidate is registered on
// systems other than darwin and windows.

// isUnsupported reports whether err says that the operating system offers
// no encoder for the request. Without an operating system candidate no
// error says so.
func isUnsupported(err error) bool { return false }
