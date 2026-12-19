//go:build linux

package newdesktop

import "strings"

// desktopEntryGroup is the group of a desktop entry that describes it.
const desktopEntryGroup = "[Desktop Entry]"

// sessionEntry is what the agent reads of the desktop entry of an X session.
type sessionEntry struct {
	// exec is the command line of the session's program, and tryExec a
	// program that has to be there for the session to run.
	exec, tryExec string
	// desktopNames are the names of the desktop the session runs, in order.
	desktopNames []string
	// hidden and noDisplay are set when the entry is to be treated as gone.
	hidden, noDisplay bool
}

// parseSession reads a desktop entry as the Desktop Entry Specification
// describes it, as far as an X session needs: the keys Exec, TryExec,
// DesktopNames, Hidden and NoDisplay of the group [Desktop Entry]. Spaces
// around a line, its key and its value do not count, and the first of two
// equal keys wins. Anything it does not understand is skipped.
func parseSession(data []byte) sessionEntry {
	var e sessionEntry
	inGroup := false
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "["):
			inGroup = line == desktopEntryGroup
			continue
		case !inGroup:
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if seen[key] {
			continue
		}
		seen[key] = true
		switch key {
		case "Exec":
			e.exec = value
		case "TryExec":
			e.tryExec = value
		case "DesktopNames":
			e.desktopNames = splitList(value)
		case "Hidden":
			e.hidden = value == "true"
		case "NoDisplay":
			e.noDisplay = value == "true"
		}
	}
	return e
}

// splitList splits a value of the type string(s): the items end with a
// semicolon, the last one may not. Empty items are dropped.
func splitList(value string) []string {
	var items []string
	for item := range strings.SplitSeq(value, ";") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}
