package registration

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestCommitPullSignatureRequired(t *testing.T) {
	dir := t.TempDir()
	saved := saveSigningKeyIdentity(t, dir)

	if err := CommitPullSignatureRequired(dir); err != nil {
		t.Fatalf("CommitPullSignatureRequired: %v", err)
	}
	got, err := LoadIdentity(dir)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	want := *saved
	want.PullSignatureRequired = true
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("loaded identity = %+v, want %+v", *got, want)
	}
	first := readFile(t, dir, "identity.json")
	if !bytes.Contains(first, []byte(`"pull_signature_required": true`)) {
		t.Errorf("identity.json = %s, want pull_signature_required true", first)
	}

	if err := CommitPullSignatureRequired(dir); err != nil {
		t.Fatalf("second CommitPullSignatureRequired: %v", err)
	}
	if second := readFile(t, dir, "identity.json"); !bytes.Equal(first, second) {
		t.Errorf("identity.json changed on a second call:\n%s\nwant\n%s", second, first)
	}
}

func TestCommitPullSignatureRequired_NotRegistered(t *testing.T) {
	dir := t.TempDir()
	err := CommitPullSignatureRequired(dir)
	if !errors.Is(err, ErrNotRegistered) || !strings.HasPrefix(err.Error(), "registration: commit pull signature requirement:") {
		t.Errorf("error = %v, want ErrNotRegistered under the commit's prefix", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("data dir holds %v (%v), want nothing", entries, err)
	}
}
