package config

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, content string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

func TestReasoningEffortDefaultsOnlyForDefaultModel(t *testing.T) {
	for content, want := range map[string]string{
		"server:\n  port: 8080\n":                                 "low",
		"openai:\n  model: other\n":                               "",
		"openai:\n  model: other\n  reasoning_effort: high\n":     "high",
		"openai:\n  temperature: 0.3\n  reasoning_effort: none\n": "none",
	} {
		cfg, err := load(t, content)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OpenAI.ReasoningEffort != want {
			t.Errorf("%q: reasoning effort = %q, want %q", content, cfg.OpenAI.ReasoningEffort, want)
		}
	}
}

func TestSecretsComeFromEnvironment(t *testing.T) {
	t.Setenv("NOIZR_REDIS_PASSWORD", "redis")
	t.Setenv("NOIZR_OPENAI_API_KEY", "openai")
	t.Setenv("NOIZR_FORWARDER_AUTH_TOKEN", "token")
	cfg, err := load(t, "server:\n  port: 8080\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Redis.Password != "redis" || cfg.OpenAI.APIKey != "openai" || cfg.Forwarder.AuthToken != "token" {
		t.Fatalf("secrets not applied: %+v", cfg)
	}
}

func TestRejectsBadForwarderURL(t *testing.T) {
	if _, err := load(t, "forwarder:\n  enabled: true\n  url: not-a-url\n"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	if _, err := LoadConfig("../../config-example.yaml"); err != nil {
		t.Fatal(err)
	}
}
