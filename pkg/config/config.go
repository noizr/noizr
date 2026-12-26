package config

import (
	"fmt"
	"net/url"
	"time"

	"os"

	"github.com/spf13/viper"

	"noizr/pkg/fleet"
)

// Formats of what the forwarder sends
const (
	FormatNoizr = "noizr"
	FormatOCSF  = "ocsf"
)

// Config holds the application configuration
type Config struct {
	Server struct {
		Port int `mapstructure:"port" validate:"required,min=1,max=65535"`
	} `mapstructure:"server"`

	// Receiver decides who may send events
	Receiver struct {
		// LocalCluster names the cluster noizr itself runs in, LocalToken is what
		// its Falco and agent identify with. More clusters are added in the console.
		LocalCluster string `mapstructure:"local_cluster"`
		LocalToken   string `mapstructure:"local_token"`
		// AllowAnonymous accepts events without a token, as from the local cluster
		AllowAnonymous bool `mapstructure:"allow_anonymous"`
	} `mapstructure:"receiver"`

	Console struct {
		// Users maps lower-case user names to passwords
		Users        map[string]string `mapstructure:"users"`
		SessionHours int               `mapstructure:"session_hours" validate:"min=1"`
		// SecureCookies restricts the session to HTTPS
		SecureCookies bool `mapstructure:"secure_cookies"`
	} `mapstructure:"console"`

	Agent struct {
		// ServerURL is the address of the receiver
		ServerURL string `mapstructure:"server_url"`
		Cluster   string `mapstructure:"cluster"`
		Token     string `mapstructure:"token"`
		// CAFile verifies the receiver, in addition to the system's certificates
		CAFile   string        `mapstructure:"ca_file"`
		Interval time.Duration `mapstructure:"interval" validate:"min=5s"`
		// Node makes the agent report the processes of this machine, and only them
		Node string `mapstructure:"node"`
		// ProcPath is where the machine's /proc is
		ProcPath string `mapstructure:"proc_path"`
	} `mapstructure:"agent"`

	History struct {
		MaxAlerts     int64 `mapstructure:"max_alerts" validate:"min=1"`
		RetentionDays int   `mapstructure:"retention_days" validate:"min=1"`
	} `mapstructure:"history"`

	Redis struct {
		Address  string `mapstructure:"address" validate:"required"`
		Password string `mapstructure:"password"`
		DB       int    `mapstructure:"db" validate:"min=0,max=15"`
	} `mapstructure:"redis"`

	OpenAI struct {
		APIKey          string        `mapstructure:"api_key"`
		BaseURL         string        `mapstructure:"base_url"`
		Model           string        `mapstructure:"model" validate:"required"`
		ReasoningEffort string        `mapstructure:"reasoning_effort"`
		Temperature     float32       `mapstructure:"temperature" validate:"min=0,max=2"`
		MaxTokens       int           `mapstructure:"max_tokens" validate:"min=1,max=128000"`
		Timeout         time.Duration `mapstructure:"timeout" validate:"min=1s"`
		SystemPrompt    string        `mapstructure:"system_prompt"`
	} `mapstructure:"openai"`

	Forwarder struct {
		Enabled    bool   `mapstructure:"enabled"`
		URL        string `mapstructure:"url" validate:"omitempty,url"`
		AuthToken  string `mapstructure:"auth_token"`
		RetryCount int    `mapstructure:"retry_count" validate:"min=0,max=10"`
		// Format is FormatNoizr or FormatOCSF
		Format string `mapstructure:"format" validate:"oneof=noizr ocsf"`
	} `mapstructure:"forwarder"`

	ProcessorSettings struct {
		CorrelationTimeframeMinutes    int     `mapstructure:"correlation_timeframe_minutes" validate:"min=1,max=60"`
		MinConfidenceScore             float64 `mapstructure:"min_confidence_score" validate:"min=0,max=1"`
		IdleProcessingThresholdSeconds int     `mapstructure:"idle_processing_threshold_seconds" validate:"min=10,max=300"`
		// RepeatWindowMinutes is how long repeats of analyzed events are added to
		// the earlier alert instead of being analyzed again. Zero turns it off.
		RepeatWindowMinutes int `mapstructure:"repeat_window_minutes" validate:"min=0"`
	} `mapstructure:"processor_settings"`

	// New configuration sections
	Metrics struct {
		Enabled bool   `mapstructure:"enabled"`
		Path    string `mapstructure:"path"`
	} `mapstructure:"metrics"`

	Health struct {
		Enabled bool   `mapstructure:"enabled"`
		Path    string `mapstructure:"path"`
	} `mapstructure:"health"`

	CircuitBreaker struct {
		FailureThreshold int           `mapstructure:"failure_threshold" validate:"min=1,max=100"`
		Timeout          time.Duration `mapstructure:"timeout" validate:"min=1s,max=5m"`
		SuccessThreshold int           `mapstructure:"success_threshold" validate:"min=1,max=100"`
	} `mapstructure:"circuit_breaker"`

	Logging struct {
		Level      string `mapstructure:"level" validate:"oneof=debug info warn error"`
		Format     string `mapstructure:"format" validate:"oneof=json text"`
		OutputPath string `mapstructure:"output_path"`
	} `mapstructure:"logging"`
}

// LoadConfig loads the configuration from the specified file
func LoadConfig(configPath string) (*Config, error) {
	v := viper.New()

	// Set default values
	setDefaults(v)

	// If a config file is provided, use it directly
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		// Search for a config file if none is provided
		v.SetConfigType("yaml")
		v.SetConfigName("config")
		v.AddConfigPath(".")
		v.AddConfigPath("./config")
		v.AddConfigPath("/etc/noizr")
	}

	if err := v.ReadInConfig(); err != nil {
		// Return error with more details
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			return nil, fmt.Errorf("config file not found: %v", err)
		}
		return nil, fmt.Errorf("error reading config file: %v", err)
	}

	// The default model reasons; a model chosen by the user may not
	if !v.InConfig("openai.model") {
		v.SetDefault("openai.reasoning_effort", "low")
	}

	var config Config
	if err := v.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("unable to decode config into struct: %v", err)
	}

	// Override sensitive values from environment if present
	overrideFromEnv(&config)

	// Validate configuration
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %v", err)
	}

	return &config, nil
}

// setDefaults sets default configuration values
func setDefaults(v *viper.Viper) {
	// Server defaults
	v.SetDefault("server.port", 8080)

	// Receiver, console and agent defaults
	v.SetDefault("receiver.local_cluster", "local")
	v.SetDefault("console.session_hours", 12)
	v.SetDefault("agent.interval", "30s")
	v.SetDefault("agent.proc_path", "/proc")

	// History defaults
	v.SetDefault("history.max_alerts", 5000)
	v.SetDefault("history.retention_days", 30)

	// Redis defaults
	v.SetDefault("redis.address", "localhost:6379")
	v.SetDefault("redis.db", 0)

	// OpenAI defaults
	v.SetDefault("openai.model", "gpt-6-luna")
	v.SetDefault("openai.temperature", 0.1)
	v.SetDefault("openai.max_tokens", 4096)
	v.SetDefault("openai.timeout", "60s")

	// Forwarder defaults
	v.SetDefault("forwarder.enabled", false)
	v.SetDefault("forwarder.retry_count", 3)
	v.SetDefault("forwarder.format", FormatNoizr)

	// Processor defaults
	v.SetDefault("processor_settings.correlation_timeframe_minutes", 5)
	v.SetDefault("processor_settings.min_confidence_score", 0.7)
	v.SetDefault("processor_settings.idle_processing_threshold_seconds", 60)
	v.SetDefault("processor_settings.repeat_window_minutes", 60)

	// Metrics defaults
	v.SetDefault("metrics.enabled", true)
	v.SetDefault("metrics.path", "/metrics")

	// Health defaults
	v.SetDefault("health.enabled", true)
	v.SetDefault("health.path", "/health")

	// Circuit breaker defaults
	v.SetDefault("circuit_breaker.failure_threshold", 5)
	v.SetDefault("circuit_breaker.timeout", "30s")
	v.SetDefault("circuit_breaker.success_threshold", 3)

	// Logging defaults
	v.SetDefault("logging.level", "info")
	v.SetDefault("logging.format", "json")
}

// overrideFromEnv overrides configuration values from environment variables
func overrideFromEnv(config *Config) {
	if pwd := os.Getenv("NOIZR_REDIS_PASSWORD"); pwd != "" {
		config.Redis.Password = pwd
	}
	if key := os.Getenv("NOIZR_OPENAI_API_KEY"); key != "" {
		config.OpenAI.APIKey = key
	}
	if token := os.Getenv("NOIZR_FORWARDER_AUTH_TOKEN"); token != "" {
		config.Forwarder.AuthToken = token
	}
	if token := os.Getenv("NOIZR_LOCAL_TOKEN"); token != "" {
		config.Receiver.LocalToken = token
	}
	if password := os.Getenv("NOIZR_CONSOLE_ADMIN_PASSWORD"); password != "" {
		if config.Console.Users == nil {
			config.Console.Users = map[string]string{}
		}
		config.Console.Users["admin"] = password
	}
	if token := os.Getenv("NOIZR_AGENT_TOKEN"); token != "" {
		config.Agent.Token = token
	}
	if node := os.Getenv("NOIZR_AGENT_NODE"); node != "" {
		config.Agent.Node = node
	}
	if level := os.Getenv("NOIZR_LOG_LEVEL"); level != "" {
		config.Logging.Level = level
	}
}

// validateConfig validates the configuration
func validateConfig(config *Config) error {
	// Validate server port
	if config.Server.Port < 1 || config.Server.Port > 65535 {
		return fmt.Errorf("server port must be between 1 and 65535")
	}

	// Validate receiver, console, agent and history
	if !fleet.ValidClusterName(config.Receiver.LocalCluster) {
		return fmt.Errorf("receiver local cluster must consist of lower-case letters, digits and dashes")
	}
	if config.Console.SessionHours < 1 {
		return fmt.Errorf("console session hours must be at least 1")
	}
	if config.Agent.Interval < 5*time.Second {
		return fmt.Errorf("agent interval must be at least 5s")
	}
	if config.History.MaxAlerts < 1 || config.History.RetentionDays < 1 {
		return fmt.Errorf("history max alerts and retention days must be at least 1")
	}

	// Validate Redis configuration
	if config.Redis.Address == "" {
		return fmt.Errorf("redis address is required")
	}
	if config.Redis.DB < 0 || config.Redis.DB > 15 {
		return fmt.Errorf("redis db must be between 0 and 15")
	}

	// Validate OpenAI configuration
	if config.OpenAI.Model == "" {
		return fmt.Errorf("OpenAI model is required")
	}
	if config.OpenAI.Temperature < 0 || config.OpenAI.Temperature > 2 {
		return fmt.Errorf("OpenAI temperature must be between 0 and 2")
	}
	if config.OpenAI.MaxTokens < 1 || config.OpenAI.MaxTokens > 128000 {
		return fmt.Errorf("OpenAI max tokens must be between 1 and 128000")
	}
	if config.OpenAI.Timeout < time.Second {
		return fmt.Errorf("OpenAI timeout must be at least 1s")
	}

	// Validate forwarder configuration
	if config.Forwarder.Enabled {
		if config.Forwarder.URL == "" {
			return fmt.Errorf("forwarder URL is required when enabled")
		}
		if u, err := url.Parse(config.Forwarder.URL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("invalid forwarder URL: %q", config.Forwarder.URL)
		}
		if config.Forwarder.RetryCount < 0 || config.Forwarder.RetryCount > 10 {
			return fmt.Errorf("forwarder retry count must be between 0 and 10")
		}
		if config.Forwarder.Format != FormatNoizr && config.Forwarder.Format != FormatOCSF {
			return fmt.Errorf("forwarder format must be %q or %q", FormatNoizr, FormatOCSF)
		}
	}

	// Validate processor settings
	if config.ProcessorSettings.CorrelationTimeframeMinutes < 1 || config.ProcessorSettings.CorrelationTimeframeMinutes > 60 {
		return fmt.Errorf("correlation timeframe must be between 1 and 60 minutes")
	}
	if config.ProcessorSettings.MinConfidenceScore < 0 || config.ProcessorSettings.MinConfidenceScore > 1 {
		return fmt.Errorf("min confidence score must be between 0 and 1")
	}
	if config.ProcessorSettings.IdleProcessingThresholdSeconds < 10 || config.ProcessorSettings.IdleProcessingThresholdSeconds > 300 {
		return fmt.Errorf("idle processing threshold must be between 10 and 300 seconds")
	}

	if config.ProcessorSettings.RepeatWindowMinutes < 0 {
		return fmt.Errorf("repeat window must not be negative")
	}

	// Validate circuit breaker settings
	if config.CircuitBreaker.FailureThreshold < 1 || config.CircuitBreaker.FailureThreshold > 100 {
		return fmt.Errorf("circuit breaker failure threshold must be between 1 and 100")
	}
	if config.CircuitBreaker.Timeout < time.Second || config.CircuitBreaker.Timeout > 5*time.Minute {
		return fmt.Errorf("circuit breaker timeout must be between 1s and 5m")
	}
	if config.CircuitBreaker.SuccessThreshold < 1 || config.CircuitBreaker.SuccessThreshold > 100 {
		return fmt.Errorf("circuit breaker success threshold must be between 1 and 100")
	}

	// Validate logging configuration
	switch config.Logging.Level {
	case "debug", "info", "warn", "error":
		// Valid levels
	default:
		return fmt.Errorf("invalid log level: %s", config.Logging.Level)
	}

	switch config.Logging.Format {
	case "json", "text":
		// Valid formats
	default:
		return fmt.Errorf("invalid log format: %s", config.Logging.Format)
	}

	return nil
}
