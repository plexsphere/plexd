//go:build !(linux && (amd64 || arm64))

package cmd

import "testing"

// Only the builds that serve desktop sessions have a screen agent; the others
// leave out the capture, the encoder and the WebRTC stack with it.
func TestDesktopAgentCmd_NotBuilt(t *testing.T) {
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "desktop-agent" {
			t.Fatal("desktop-agent is a command of a build that serves no desktop sessions")
		}
	}
}
