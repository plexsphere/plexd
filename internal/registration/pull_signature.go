package registration

import (
	"encoding/json"
	"fmt"

	"github.com/plexsphere/plexd/internal/fsutil"
)

// CommitPullSignatureRequired persists that the control plane signs every
// state pull, into identity.json's pull_signature_required, so a restart
// refuses a pull without a valid signature from its first pull on. The
// api client calls it after the first verified pull.
//
// It re-reads the group under identityMu and changes only that member, so
// every other field, last_rotation included, is written back as it was
// loaded, and the key files are not written at all.
//
// An empty data dir returns an error wrapping ErrNotRegistered and writes
// nothing.
func CommitPullSignatureRequired(dataDir string) error {
	// identityMu makes the read-modify-write below atomic against SaveIdentity
	// and CommitRotatedKey; see its declaration.
	identityMu.Lock()
	defer identityMu.Unlock()

	current, err := LoadIdentity(dataDir)
	if err != nil {
		return fmt.Errorf("registration: commit pull signature requirement: %w", err)
	}

	// Rewrite identity.json without SaveIdentity's remove-first step, for the
	// reason CommitRotatedKey gives: an identity-less window would force an
	// impossible re-registration on a crash.
	current.PullSignatureRequired = true
	jsonData, err := json.MarshalIndent(current, "", "  ")
	if err != nil {
		return fmt.Errorf("registration: commit pull signature requirement: %w", err)
	}
	if err := fsutil.WriteFileAtomic(dataDir, "identity.json", jsonData, 0600); err != nil {
		return fmt.Errorf("registration: commit pull signature requirement: %w", err)
	}
	return nil
}
