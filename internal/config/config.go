// Package config loads optional file-based configuration. Secrets in the
// config file are a fallback for headless operation; the age secret store
// is preferred when the server is unlocked.
package config

import (
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

type Config struct {
	UniFi UniFiConfig `toml:"unifi"`
}

type UniFiConfig struct {
	BaseURL string `toml:"base_url"` // https://192.168.1.1
	APIKey  string `toml:"api_key"`
	Site    string `toml:"site"` // default "default"
}

// Path returns the config file path within the data dir.
func Path(dataDir string) string { return filepath.Join(dataDir, "config.toml") }

// Load reads config.toml if present. A missing file is not an error.
func Load(dataDir string) (*Config, error) {
	c := &Config{}
	c.UniFi.Site = "default"
	data, err := os.ReadFile(Path(dataDir))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := toml.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if c.UniFi.Site == "" {
		c.UniFi.Site = "default"
	}
	return c, nil
}

// Save writes config.toml with 0600 permissions (it may hold an API key).
func Save(dataDir string, c *Config) error {
	path := Path(dataDir)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return toml.NewEncoder(f).Encode(c)
}
