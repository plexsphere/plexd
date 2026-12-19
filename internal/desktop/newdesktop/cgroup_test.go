//go:build linux

package newdesktop

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writeProcFile writes the file name of proc's self directory.
func writeProcFile(t *testing.T, opt options, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(opt.procRoot, "self", name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The agent's cgroup is found in proc's self/cgroup, and its directory under
// the mount of the cgroup2 hierarchy that proc's self/mountinfo names.
func TestCgroupProcs(t *testing.T) {
	const scope = "0::" + testScope + "\n"
	for _, tc := range []struct {
		name string
		// cgroup is proc's self/cgroup, and mountinfo proc's self/mountinfo
		// with %[1]s for testCgroupMount.
		cgroup, mountinfo string
		// want is the file below testCgroupMount, "" for a refusal.
		want string
	}{
		{name: "a host of cgroup v2 alone", cgroup: scope, mountinfo: cgroupV2Alone.mountinfo,
			want: testScope + "/cgroup.procs"},
		{name: "a host in systemd's hybrid mode", cgroup: cgroupHybrid.v1 + scope, mountinfo: cgroupHybrid.mountinfo,
			want: "/unified" + testScope + "/cgroup.procs"},
		{name: "a line without optional fields", cgroup: scope,
			mountinfo: "34 24 0:29 / %[1]s rw - cgroup2 cgroup2 rw\n", want: testScope + "/cgroup.procs"},
		{name: "a line with several optional fields", cgroup: scope,
			mountinfo: "34 24 0:29 / %[1]s rw shared:10 master:3 propagate_from:2 - cgroup2 cgroup2 rw\n", want: testScope + "/cgroup.procs"},
		{name: "a mount of a part of the hierarchy that holds the cgroup", cgroup: scope,
			mountinfo: "34 24 0:29 /user.slice/user-1000.slice %[1]s rw - cgroup2 cgroup2 rw\n", want: "/session-7.scope/cgroup.procs"},
		{name: "a mount of the cgroup itself", cgroup: scope,
			mountinfo: "34 24 0:29 " + testScope + " %[1]s rw - cgroup2 cgroup2 rw\n", want: "/cgroup.procs"},
		{name: "the first mount that holds the cgroup wins", cgroup: scope,
			mountinfo: "33 24 0:29 /system.slice %[1]s/other rw - cgroup2 cgroup2 rw\n" +
				"34 24 0:29 / %[1]s rw - cgroup2 cgroup2 rw\n" +
				"35 24 0:29 / %[1]s/later rw - cgroup2 cgroup2 rw\n",
			want: testScope + "/cgroup.procs"},
		{name: "a mount of a sibling whose name starts the same", cgroup: scope,
			mountinfo: "34 24 0:29 /user.slice/user-1000.slice/session-7 %[1]s rw - cgroup2 cgroup2 rw\n"},
		{name: "a mount of another part of the hierarchy", cgroup: scope,
			mountinfo: "34 24 0:29 /system.slice %[1]s rw - cgroup2 cgroup2 rw\n"},
		{name: "the v1 hierarchies alone", cgroup: scope,
			mountinfo: "27 25 0:24 / %[1]s/systemd rw - cgroup cgroup rw,xattr,name=systemd\n"},
		{name: "a line cut short", cgroup: scope,
			mountinfo: "34 24 0:29 / %[1]s rw - cgroup2\n" + "34 24 0:29 / %[1]s - cgroup2 cgroup2 rw\n"},
		{name: "a mount point that is not absolute", cgroup: scope,
			mountinfo: "34 24 0:29 / cgroup rw - cgroup2 cgroup2 rw\n"},
		{name: "the root cgroup", cgroup: "0::/\n", mountinfo: cgroupV2Alone.mountinfo},
		{name: "a cgroup outside the namespace", cgroup: "0::/.." + testScope + "\n", mountinfo: cgroupV2Alone.mountinfo},
		{name: "a path that is not clean", cgroup: "0::" + testScope + "/\n", mountinfo: cgroupV2Alone.mountinfo},
		{name: "a relative path", cgroup: "0::user.slice\n", mountinfo: cgroupV2Alone.mountinfo},
		{name: "no line of the cgroup2 hierarchy", cgroup: "1:name=systemd:" + testScope + "\n", mountinfo: cgroupV2Alone.mountinfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := testOptions(t, nil, nil)
			mount := testCgroupMount(opt)
			writeProcFile(t, opt, "cgroup", tc.cgroup)
			writeProcFile(t, opt, "mountinfo", fmt.Sprintf(tc.mountinfo, escapeMountinfo(mount)))
			d := &Desktop{opt: opt}
			got, err := d.cgroupProcs()
			switch {
			case tc.want == "" && err == nil:
				t.Errorf("cgroupProcs = %q, want a refusal", got)
			case tc.want != "" && (err != nil || got != mount+tc.want):
				t.Errorf("cgroupProcs = %q, %v; want %q", got, err, mount+tc.want)
			}
		})
	}
}

// The name and the parent come from proc's stat, also of a process whose name
// holds parentheses and spaces.
func TestParseStat(t *testing.T) {
	for _, tc := range []struct {
		name, stat string
		want       string
		parent     int
		// bad is a line parseStat refuses.
		bad bool
	}{
		{name: "systemd's (sd-pam)", stat: "4101 ((sd-pam)) S 4100 4100 4100 0 -1 1077936448 41 0 0 0 0 0 0 0 20 0 1 0\n",
			want: "(sd-pam)", parent: 4100},
		{name: "a name with spaces and a parenthesis", stat: "7 (a) b) c) R 1 7 7 0 -1\n", want: "a) b) c", parent: 1},
		{name: "an empty name", stat: "7 () S 1 7\n", want: "", parent: 1},
		{name: "no name", stat: "7 S 1 7\n", bad: true},
		{name: "a closing parenthesis first", stat: "7 )x( S 1 7\n", bad: true},
		{name: "no parent", stat: "7 (sleep) S\n", bad: true},
		{name: "a parent that is no number", stat: "7 (sleep) S x 7\n", bad: true},
		{name: "nothing", stat: "", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, parent, ok := parseStat([]byte(tc.stat))
			switch {
			case tc.bad && ok:
				t.Errorf("parseStat = %q, %d; want a refusal", name, parent)
			case !tc.bad && (!ok || name != tc.want || parent != tc.parent):
				t.Errorf("parseStat = %q, %d, %v; want %q, %d", name, parent, ok, tc.want, tc.parent)
			}
		})
	}
}

// A mount point with a space, a tab, a newline or a backslash in it is written
// in mountinfo with octal escapes, which are undone.
func TestCgroupProcs_EscapedMountPoint(t *testing.T) {
	opt := testOptions(t, nil, nil)
	mount := testCgroupMount(opt) + "/a b\tc\nd\\e"
	writeProcFile(t, opt, "cgroup", "0::"+testScope+"\n")
	writeProcFile(t, opt, "mountinfo", fmt.Sprintf(cgroupV2Alone.mountinfo, escapeMountinfo(mount)))
	d := &Desktop{opt: opt}
	if got, err := d.cgroupProcs(); err != nil || got != mount+testScope+"/cgroup.procs" {
		t.Errorf("cgroupProcs = %q, %v; want %q", got, err, mount+testScope+"/cgroup.procs")
	}
	for _, tc := range []struct{ in, want string }{
		{`/sys/fs/cgroup`, "/sys/fs/cgroup"},
		{`/a\040b`, "/a b"},
		{`/a\134040`, `/a\040`},
		{`/a\`, `/a\`},
		{`/a\04`, `/a\04`},
		{`/a\089`, `/a\089`},
		{`/a\400`, `/a\400`},
	} {
		if got := unescapeMountinfo(tc.in); got != tc.want {
			t.Errorf("unescapeMountinfo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
