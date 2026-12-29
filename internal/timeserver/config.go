package timeserver

// Config is the time_server section of the agent configuration.
type Config struct {
	// Enabled is the consent to serve other machines while the control
	// plane marks the Node as a time server. Nil means true. False changes
	// nothing for the programs of the host, which find the time server at
	// 127.0.0.1 in either case.
	// Default: true
	Enabled *bool `yaml:"enabled"`
}

// IsEnabled reports whether the host may serve other machines: true unless
// enabled is false.
func (c Config) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}
