package config

import (
	"fmt"
	"net/url"
	"time"

	"os"

	"github.com/spf13/viper"
)

// Config holds the application configuration
type Config struct {
	Server struct {
		Port int `mapstructure:"port" validate:"required,min=1,max=65535"`
	} `mapstructure:"server"`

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
	} `mapstructure:"forwarder"`

	ProcessorSettings struct {
		CorrelationTimeframeMinutes    int     `mapstructure:"correlation_timeframe_minutes" validate:"min=1,max=60"`
		MinConfidenceScore             float64 `mapstructure:"min_confidence_score" validate:"min=0,max=1"`
		IdleProcessingThresholdSeconds int     `mapstructure:"idle_processing_threshold_seconds" validate:"min=10,max=300"`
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

	// Processor defaults
	v.SetDefault("processor_settings.correlation_timeframe_minutes", 5)
	v.SetDefault("processor_settings.min_confidence_score", 0.7)
	v.SetDefault("processor_settings.idle_processing_threshold_seconds", 60)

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
