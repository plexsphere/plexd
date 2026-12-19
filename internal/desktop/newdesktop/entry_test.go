//go:build linux

package newdesktop

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry string
		want  sessionEntry
	}{
		{name: "an empty file", entry: "", want: sessionEntry{}},
		{name: "a file without the group",
			entry: "Exec=startxfce4\nTryExec=startxfce4\n[Desktop Action new]\nExec=startxfce4 --new\nHidden=true\n",
			want:  sessionEntry{}},
		{name: "values with trailing spaces",
			entry: "[Desktop Entry]\nExec=startxfce4   \nTryExec = startxfce4 \t\nDesktopNames = XFCE ; Test ;  \nHidden=true  \nNoDisplay=true \n",
			want:  sessionEntry{exec: "startxfce4", tryExec: "startxfce4", desktopNames: []string{"XFCE", "Test"}, hidden: true, noDisplay: true}},
		{name: "the session of XFCE",
			entry: "[Desktop Entry]\n# A comment\nVersion=1.0\nName=Xfce Session\nName[de]=Xfce-Sitzung\n" +
				"Exec=startxfce4\nTryExec=startxfce4\nIcon=\nType=Application\nDesktopNames=XFCE\n",
			want: sessionEntry{exec: "startxfce4", tryExec: "startxfce4", desktopNames: []string{"XFCE"}}},
		{name: "the keys of another group do not count",
			entry: "[Desktop Entry]\nExec=startxfce4\n\n[Desktop Action safe]\nExec=startxfce4 --safe\nHidden=true\nDesktopNames=GNOME\n",
			want:  sessionEntry{exec: "startxfce4"}},
		{name: "the first of two keys wins",
			entry: "[Desktop Entry]\nExec=first\nExec=second\nHidden=false\nHidden=true\n",
			want:  sessionEntry{exec: "first"}},
		{name: "a boolean is true or false",
			entry: "[Desktop Entry]\nExec=startxfce4\nHidden=True\nNoDisplay=1\n",
			want:  sessionEntry{exec: "startxfce4"}},
		{name: "a list with an empty item",
			entry: "[Desktop Entry]\nDesktopNames=;ubuntu:GNOME;;\n",
			want:  sessionEntry{desktopNames: []string{"ubuntu:GNOME"}}},
		{name: "line ends of DOS",
			entry: "[Desktop Entry]\r\nExec=startlxqt\r\nDesktopNames=LXQt\r\n",
			want:  sessionEntry{exec: "startlxqt", desktopNames: []string{"LXQt"}}},
		{name: "a line without an equals sign",
			entry: "[Desktop Entry]\nExec\nTryExec=startxfce4\n",
			want:  sessionEntry{tryExec: "startxfce4"}},
		{name: "a localized key is another key",
			entry: "[Desktop Entry]\nExec[de]=startxfce4\n",
			want:  sessionEntry{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseSession([]byte(tc.entry)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseSession(%q) = %+v, want %+v", tc.entry, got, tc.want)
			}
		})
	}
}

func FuzzParseSession(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(xfceEntry))
	f.Add([]byte(ubuntuXorgEntry))
	f.Add([]byte("[Desktop Entry]\r\nExec = a \r\nDesktopNames=;;a;\r\n[Other]\nExec=b\n"))
	f.Add([]byte("[\n]\n=\n[Desktop Entry\nExec==\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		e := parseSession(data)
		for _, name := range e.desktopNames {
			if name == "" || name != strings.TrimSpace(name) || strings.Contains(name, ";") {
				t.Errorf("parseSession(%q) has the desktop name %q", data, name)
			}
		}
		if e.exec != strings.TrimSpace(e.exec) || strings.Contains(e.exec, "\n") {
			t.Errorf("parseSession(%q) has the Exec %q", data, e.exec)
		}
	})
}
