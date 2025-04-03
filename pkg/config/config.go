package config

import (
	"fmt"
	"github.com/spf13/viper"
	"os"
)

// Config holds the application configuration
type Config struct {
	Server struct {
		Port int `mapstructure:"port"`
	} `mapstructure:"server"`
	
	Redis struct {
		Address  string `mapstructure:"address"`
		Password string `mapstructure:"password"`
		DB       int    `mapstructure:"db"`
	} `mapstructure:"redis"`
	
	OpenAI struct {
		APIKey       string  `mapstructure:"api_key"`
		Model        string  `mapstructure:"model"`
		Temperature  float32 `mapstructure:"temperature"`
		MaxTokens    int     `mapstructure:"max_tokens"`
		SystemPrompt string  `mapstructure:"system_prompt"`
	} `mapstructure:"openai"`
	
	Forwarder struct {
		Enabled    bool   `mapstructure:"enabled"`
		URL        string `mapstructure:"url"`
		AuthToken  string `mapstructure:"auth_token"`
		RetryCount int    `mapstructure:"retry_count"`
	} `mapstructure:"forwarder"`
	
	ProcessorSettings struct {
		CorrelationTimeframeMinutes      int     `mapstructure:"correlation_timeframe_minutes"`
		MinConfidenceScore               float64 `mapstructure:"min_confidence_score"`
		IdleProcessingThresholdSeconds   int     `mapstructure:"idle_processing_threshold_seconds"`
	} `mapstructure:"processor_settings"`
}

// LoadConfig loads the configuration from the specified file
func LoadConfig(configPath string) (*Config, error) {
	v := viper.New()
	
	// Set default values
	v.SetDefault("server.port", 8080)
	v.SetDefault("redis.address", "localhost:6379")
	v.SetDefault("redis.db", 0)
	v.SetDefault("openai.model", "gpt-4")
	v.SetDefault("openai.temperature", 0.1)
	v.SetDefault("openai.max_tokens", 1024)
	v.SetDefault("forwarder.enabled", false)
	v.SetDefault("forwarder.retry_count", 3)
	v.SetDefault("processor_settings.correlation_timeframe_minutes", 5)
	v.SetDefault("processor_settings.min_confidence_score", 0.7)
	v.SetDefault("processor_settings.idle_processing_threshold_seconds", 60)
	
	// If a config file is provided, use it directly
	if configPath != "" {
		v.SetConfigFile(configPath) // Use the provided config path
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
	
	var config Config
	if err := v.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("unable to decode config into struct: %v", err)
	}
	
	// Only override these specific sensitive values from environment if present
	// This allows secrets to be injected via environment variables
	if pwd := os.Getenv("NOIZR_REDIS_PASSWORD"); pwd != "" {
		config.Redis.Password = pwd
	}
	if key := os.Getenv("NOIZR_OPENAI_API_KEY"); key != "" {
		config.OpenAI.APIKey = key
	}
	
	return &config, nil
} 