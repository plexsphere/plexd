package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinCommand_Help(t *testing.T) {
	output := executeHelp(t, "join", "--help")
	if !strings.Contains(output, "join") {
		t.Errorf("help should contain 'join', got: %s", output)
	}
	if !strings.Contains(output, "control plane") {
		t.Errorf("help should mention 'control plane', got: %s", output)
	}
	for _, flag := range []string{"--project-id", "--resource-handle", "--requested-resource-id"} {
		if !strings.Contains(output, flag) {
			t.Errorf("join help should contain global flag %q, got: %s", flag, output)
		}
	}
}

func TestJoinCommand_TokenFileFlag(t *testing.T) {
	f := joinCmd.Flags().Lookup("token-file")
	if f == nil {
		t.Fatal("expected --token-file flag to exist")
	}
	if f.DefValue != "" {
		t.Errorf("expected --token-file default to be empty, got %q", f.DefValue)
	}
	if !strings.Contains(f.Usage, "bootstrap token") {
		t.Errorf("--token-file usage should mention 'bootstrap token', got: %q", f.Usage)
	}
}

// TestJoinCommand_AbsentConfigMissingBaseURL pins that an absent config file is
// no longer the failure: join continues with defaults, and it is the base URL
// missing from the merged config that aborts the command. The explicit empty
// --api keeps the test hermetic against an ambient PLEXD_API, which feeds the
// flag default at package init.
func TestJoinCommand_AbsentConfigMissingBaseURL(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a merged config without a base URL")
	}
	want := "plexd join: api: config: BaseURL is required"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error should contain %q, got: %v", want, err)
	}
}

// TestJoinCommand_CAFileFromEnvMissing pins that plexd join reads
// PLEXD_API_TLS_CA_FILE, which it does not get through loadMergedConfig as
// plexd up does, and that a bundle it cannot read stops the command at client
// creation with the path in the error, before the registration that would
// spend the token. There is no config file, so the variable is the only source
// of the path.
func TestJoinCommand_CAFileFromEnvMissing(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	caFile := filepath.Join(t.TempDir(), "missing-ca.pem")
	t.Setenv("PLEXD_API_TLS_CA_FILE", caFile)

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=https://127.0.0.1:1")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a CA file that does not exist")
	}
	for _, want := range []string{"plexd join: create client: api: config: tls_ca_file:", caFile} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got: %v", want, err)
		}
	}
}

// TestJoinCommand_ProxyFromEnvIsValidated pins that plexd join reads
// PLEXD_API_PROXY and validates the merged configuration: a plain-HTTP base URL
// cannot be combined with a proxy. The error lacks the "create client" of a
// constructor's error, so the command stopped before it built one.
func TestJoinCommand_ProxyFromEnvIsValidated(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	t.Setenv("PLEXD_API_PROXY", "http://proxy.example:3128")

	_, err := executeCmd(t, "join", "--config", "/nonexistent/path/config.yaml", "--api=http://cp.example")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	const want = "plexd join: api: config: proxy_url needs an https base_url"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestJoinCommand_UplinksNeedAnHTTPSBaseURL pins that plexd join validates
// api.uplinks with the merged configuration: uplinks cannot be combined
// with a plain-HTTP base URL. As with the proxy, the error lacks the
// "create client" of a constructor's error, because the validation runs
// before the client is built.
func TestJoinCommand_UplinksNeedAnHTTPSBaseURL(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := "api:\n  uplinks:\n    - node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1\n      addresses: [192.0.2.10]\n      port: 8443\n      fingerprint: KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := executeCmd(t, "join", "--config", cfgPath, "--api=http://cp.example")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	const want = "plexd join: api: config: uplinks need an https base_url"
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// TestJoinCommand_MalformedConfig pins that an unparsable config file stays a
// hard error at command level and names the offending path.
func TestJoinCommand_MalformedConfig(t *testing.T) {
	oldCfgFile := cfgFile
	oldAPIURL := apiURL
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		apiURL = oldAPIURL
	})

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("{{invalid yaml"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := executeCmd(t, "join", "--config", cfgPath, "--api=")

	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)

	if err == nil {
		t.Fatal("expected error for a malformed config")
	}
	for _, want := range []string{"plexd join:", "agent: config: parse", cfgPath} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got: %v", want, err)
		}
	}
}

func TestJoinCommand_IsRegistered(t *testing.T) {
	found := false
	for _, cmd := range rootCmd.Commands() {
		if cmd.Use == "join" {
			found = true
			break
		}
	}
	if !found {
		t.Error("join should be registered as a subcommand of root")
	}
}

func TestJoinCommand_LongDescription(t *testing.T) {
	if joinCmd.Long == "" {
		t.Error("join command should have a long description")
	}
	if !strings.Contains(joinCmd.Long, "agent daemon") {
		t.Errorf("long description should mention 'agent daemon', got: %s", joinCmd.Long)
	}
}
