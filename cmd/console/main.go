// The console is noizr's web interface: the current risks and how they are
// connected, the alert history, what runs in the clusters with its known
// vulnerabilities, the tuning of Falco rules and the state of Falco in every cluster.
package main

import (
	"embed"
	"io/fs"
	"net/http"

	"github.com/gorilla/mux"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/store"
)

//go:embed web
var webFiles embed.FS

// Console serves the web interface and its API
type Console struct {
	store *store.RedisStore
	cfg   *config.Config
	risks riskFinder
}

func main() {
	cfg, redisStore := app.Start("console")
	defer redisStore.Close()
	if len(cfg.Console.Users) == 0 {
		logger.Logger.Fatal("No console users: set console.users or NOIZR_CONSOLE_ADMIN_PASSWORD")
	}

	router := app.NewRouter(cfg, health.NewChecker("redis", redisStore.Ping, nil))
	(&Console{store: redisStore, cfg: cfg}).register(router)
	app.Serve(cfg, router)
}

func (c *Console) register(router *mux.Router) {
	router.HandleFunc("/api/login", c.handleLogin).Methods("POST")
	router.HandleFunc("/api/logout", c.handleLogout).Methods("POST")

	api := router.PathPrefix("/api").Subrouter()
	api.Use(c.requireUser)
	api.HandleFunc("/me", c.handleMe).Methods("GET")
	api.HandleFunc("/overview", c.handleOverview).Methods("GET")
	api.HandleFunc("/risks", c.handleRisks).Methods("GET")
	api.HandleFunc("/risks/{id}", c.handleRisk).Methods("GET")
	api.HandleFunc("/map", c.handleMap).Methods("GET")
	api.HandleFunc("/alerts", c.handleAlerts).Methods("GET")
	api.HandleFunc("/alerts/{id}", c.handleAlert).Methods("GET")
	api.HandleFunc("/alerts/{id}/status", c.handleAlertStatus).Methods("POST")
	api.HandleFunc("/targets", c.handleTargets).Methods("GET")
	api.HandleFunc("/target", c.handleTarget).Methods("GET")
	api.HandleFunc("/rules", c.handleRules).Methods("GET")
	api.HandleFunc("/exceptions", c.handleExceptions).Methods("GET")
	api.HandleFunc("/exceptions", c.handleCreateException).Methods("POST")
	api.HandleFunc("/exceptions/preview", c.handlePreview).Methods("POST")
	api.HandleFunc("/exceptions/{id}/approve", c.handleApprove).Methods("POST")
	api.HandleFunc("/exceptions/{id}/disable", c.handleDisable).Methods("POST")
	api.HandleFunc("/exceptions/{id}", c.handleDeleteException).Methods("DELETE")
	api.HandleFunc("/clusters", c.handleClusters).Methods("GET")
	api.HandleFunc("/clusters", c.handleAddCluster).Methods("POST")
	api.HandleFunc("/clusters/{name}", c.handleRemoveCluster).Methods("DELETE")

	files, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err) // the files are part of the binary
	}
	router.PathPrefix("/").Handler(http.FileServerFS(files)).Methods("GET", "HEAD")
	router.Use(protect)
}

// protect sets headers that keep text from events from ever running as a script
func protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}
