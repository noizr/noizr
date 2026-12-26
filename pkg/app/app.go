// Package app holds the startup code shared by the Noizr services.
package app

import (
	"flag"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/store"
	"noizr/pkg/version"
)

// redisWait stays below the time after which Kubernetes would restart a pod that
// does not listen yet
const redisWait = 25 * time.Second

// Start loads the configuration as LoadConfig does and connects to Redis. It
// exits the process when any of that fails.
func Start(name string) (*config.Config, *store.RedisStore) {
	cfg := LoadConfig(name)
	redisStore, err := connectRedis(cfg)
	if err != nil {
		logger.Logger.Fatalf("Failed to connect to Redis: %v", err)
	}
	logger.Logger.Infof("Redis connected at %s", cfg.Redis.Address)

	return cfg, redisStore
}

// LoadConfig parses the command line, loads the configuration and sets up
// logging. It exits the process when any of that fails.
func LoadConfig(name string) *config.Config {
	configPath := flag.String("config", "", "Path to config file")
	logLevel := flag.String("log-level", "", "Log level: debug, info, warn or error (default: logging.level from the config)")
	port := flag.Int("port", 0, "HTTP port (default: server.port from the config)")
	flag.Parse()

	logger.Initialize(*logLevel)
	log := logger.Logger

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	if *port != 0 {
		cfg.Server.Port = *port
	}
	if *logLevel == "" {
		*logLevel = cfg.Logging.Level
	}
	if err := logger.Configure(*logLevel, cfg.Logging.Format, cfg.Logging.OutputPath); err != nil {
		log.Fatalf("Failed to set up logging: %v", err)
	}
	log.Infof("Starting %s: %s", name, version.String())

	return cfg
}

// connectRedis keeps trying for a while, since Redis often starts at the same
// time as the services
func connectRedis(cfg *config.Config) (*store.RedisStore, error) {
	deadline := time.Now().Add(redisWait)
	for {
		redisStore, err := store.NewRedisStore(cfg.Redis.Address, cfg.Redis.Password, cfg.Redis.DB)
		if err == nil || time.Now().After(deadline) {
			return redisStore, err
		}
		logger.Logger.Warnf("Waiting for Redis: %v", err)
		time.Sleep(2 * time.Second)
	}
}

// NewRouter returns a router that serves the health and metrics endpoints
func NewRouter(cfg *config.Config, checker *health.Checker) *mux.Router {
	router := mux.NewRouter()
	if cfg.Health.Enabled {
		router.HandleFunc(cfg.Health.Path, checker.Handler).Methods("GET", "HEAD")
	}
	if cfg.Metrics.Enabled {
		router.Handle(cfg.Metrics.Path, promhttp.Handler()).Methods("GET")
	}
	return router
}

// Serve listens on the configured port and exits the process when it cannot
func Serve(cfg *config.Config, handler http.Handler) {
	addr := fmt.Sprintf(":%d", cfg.Server.Port)
	logger.Logger.Infof("Listening on port %d", cfg.Server.Port)
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if err := server.ListenAndServe(); err != nil {
		logger.Logger.Fatalf("Server failed: %v", err)
	}
}
