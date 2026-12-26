// The agent runs in every cluster. It reports the state of Falco, the containers
// and the vulnerabilities of their images to noizr and applies the approved rule
// exceptions through the Falco operator. With agent.node set it reports the
// processes of that machine instead. It only makes outgoing connections.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/clientcmd"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/fleet"
	"noizr/pkg/health"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/version"
)

// maxAnswerSize limits what is read from the server
const maxAnswerSize = 8 << 20

// Agent keeps a cluster's exceptions in line with what noizr wants
type Agent struct {
	cluster *Cluster
	send    func(context.Context, *fleet.Report) (*fleet.Desired, error)
	now     func() time.Time

	// desired is the server's last answer, nil until there is one
	desired *fleet.Desired
	// broken is the revision Falco could not run with
	broken       string
	brokenReason string
	// recovering is when the exceptions were last taken back
	recovering time.Time
}

func main() {
	cfg := app.LoadConfig("agent")
	log := logger.Logger

	client, err := newClient(cfg)
	if err != nil {
		log.Fatalf("Failed to set up the connection to noizr: %v", err)
	}
	if cfg.Agent.Node != "" {
		watchProcesses(cfg, client)
		return
	}
	// Uses the pod's service account, or $KUBECONFIG outside a cluster
	kubeConfig, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	if err != nil {
		log.Fatalf("Failed to find the Kubernetes API: %v", err)
	}
	kubeConfig.QPS, kubeConfig.Burst = 20, 40 // the first round reads many reports
	kube, err := dynamic.NewForConfig(kubeConfig)
	if err != nil {
		log.Fatalf("Failed to set up the Kubernetes client: %v", err)
	}
	kubeMetadata, err := metadata.NewForConfig(kubeConfig)
	if err != nil {
		log.Fatalf("Failed to set up the Kubernetes client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var connected atomic.Bool
	checker := health.NewChecker("noizr", func(context.Context) error {
		if !connected.Load() {
			return errors.New("the last sync failed")
		}
		return nil
	}, nil)
	go app.Serve(cfg, app.NewRouter(cfg, checker))

	cluster := &Cluster{client: kube}
	// On its own, so that it never delays taking back exceptions that break Falco
	go (&Inventory{cluster: cluster, metadata: kubeMetadata, post: client.post, reports: map[string]scanReport{}}).run(ctx)

	agent := &Agent{cluster: cluster, send: client.sync, now: time.Now}
	log.Infof("Reporting cluster %s to %s every %v", cfg.Agent.Cluster, cfg.Agent.ServerURL, cfg.Agent.Interval)
	ticker := time.NewTicker(cfg.Agent.Interval)
	defer ticker.Stop()
	for {
		err := agent.step(ctx)
		connected.Store(err == nil)
		if err != nil && ctx.Err() == nil {
			log.Errorf("Sync failed: %v", err)
			metrics.RecordError("agent", "sync")
		}
		select {
		case <-ctx.Done():
			log.Info("Agent exiting")
			return
		case <-ticker.C:
		}
	}
}

// step repairs the cluster if needed, reports its state and applies the answer
func (a *Agent) step(ctx context.Context) error {
	report := a.cluster.inspect(ctx)
	report.AgentVersion = version.Version
	report.Tuning = a.checkTuning(ctx, report)

	desired, err := a.send(ctx, report)
	if err != nil {
		return err // keep what is running
	}
	a.desired = desired
	if desired.Revision != a.broken {
		a.broken, a.brokenReason = "", ""
	}
	return a.applyDesired(ctx, report)
}

// checkTuning finds out how the exceptions in the cluster are doing. It removes
// them at once when Falco fails with them, even if noizr cannot be reached.
func (a *Agent) checkTuning(ctx context.Context, report *fleet.Report) fleet.Tuning {
	log := logger.Logger
	failed := func(revision string, err error) fleet.Tuning {
		log.Errorf("Failed to check the exceptions: %v", err)
		return fleet.Tuning{Revision: revision, State: fleet.TuningError, Message: err.Error()}
	}

	files, err := a.cluster.managedRulesfiles(ctx)
	if err != nil {
		return failed("", err)
	}
	if len(files) == 0 {
		if a.broken != "" {
			return fleet.Tuning{Revision: a.broken, State: fleet.TuningRolledBack, Message: a.brokenReason}
		}
		if !report.OperatorInstalled && a.desired != nil && a.desired.Revision != "" {
			return fleet.Tuning{State: fleet.TuningError,
				Message: "Exceptions need the Falco operator, which is not installed in this cluster"}
		}
		return fleet.Tuning{State: fleet.TuningNone}
	}

	pods, err := a.cluster.falcoPods(ctx)
	if err != nil {
		return failed("", err)
	}
	result := fleet.Tuning{State: fleet.TuningApplied}
	for namespace, file := range files {
		result.Revision = file.GetAnnotations()[revisionAnnotation]
		applied, err := time.Parse(time.RFC3339, file.GetAnnotations()[appliedAnnotation])
		if err != nil {
			applied = file.GetCreationTimestamp().Time
		}

		running := 0
		for i := range pods {
			if pods[i].Namespace != namespace {
				continue
			}
			if reason := failure(&pods[i], applied); reason != "" {
				log.Warnf("Removing the exceptions: %s", reason)
				if err := a.cluster.remove(ctx, namespace); err != nil {
					return failed(result.Revision, err)
				}
				a.broken, a.brokenReason, a.recovering = result.Revision, reason, a.now()
				return fleet.Tuning{Revision: a.broken, State: fleet.TuningRolledBack, Message: reason}
			}
			if status := statusOf(&pods[i]); status != nil && status.Ready {
				running++
			} else {
				result.State = fleet.TuningPending
			}
		}
		state := installed(file)
		if running == 0 || state.Status != "True" {
			result.State, result.Message = fleet.TuningPending, state.Message
		}
		// Falco reloads after the file is installed. Give a failure time to show.
		if a.now().Sub(applied) < settleTime {
			result.State = fleet.TuningPending
		}
	}
	return result
}

// settleTime is how long Falco has to run with new exceptions to count as working
const settleTime = time.Minute

// recoveryTime is how long to wait for Falco to come back after a failure before
// trying other exceptions
const recoveryTime = 10 * time.Minute

// applyDesired writes the wanted exceptions next to every Falco instance and
// removes them everywhere else
func (a *Agent) applyDesired(ctx context.Context, report *fleet.Report) error {
	if !report.OperatorInstalled {
		return nil
	}
	files, err := a.cluster.managedRulesfiles(ctx)
	if err != nil {
		return err
	}

	wanted := map[string]bool{}
	if a.desired.Revision != "" && a.desired.Revision != a.broken {
		for _, instance := range report.Instances {
			wanted[instance.Namespace] = true
		}
	}
	if a.now().Sub(a.recovering) < recoveryTime && slices.ContainsFunc(report.Nodes, func(n fleet.Node) bool { return !n.Ready }) {
		// New exceptions would be blamed for a Falco that is still down
		logger.Logger.Info("Waiting for Falco to recover before applying exceptions")
		return nil
	}
	for namespace := range wanted {
		if file := files[namespace]; file != nil && file.GetAnnotations()[revisionAnnotation] == a.desired.Revision {
			continue
		}
		if err := a.cluster.apply(ctx, namespace, a.desired, a.now()); err != nil {
			return fmt.Errorf("apply exceptions in namespace %s: %w", namespace, err)
		}
		logger.Logger.Infof("Applied exceptions %s in namespace %s", a.desired.Revision, namespace)
	}
	for namespace := range files {
		if !wanted[namespace] {
			if err := a.cluster.remove(ctx, namespace); err != nil {
				return fmt.Errorf("remove exceptions in namespace %s: %w", namespace, err)
			}
			logger.Logger.Infof("Removed the exceptions in namespace %s", namespace)
		}
	}
	return nil
}

// syncClient talks to noizr's receiver
type syncClient struct {
	url, cluster, token string
	http                *http.Client
}

func newClient(cfg *config.Config) (*syncClient, error) {
	server, err := url.Parse(cfg.Agent.ServerURL)
	if err != nil || server.Host == "" || (server.Scheme != "http" && server.Scheme != "https") {
		return nil, fmt.Errorf("agent.server_url %q is not an http or https address", cfg.Agent.ServerURL)
	}
	if !fleet.ValidClusterName(cfg.Agent.Cluster) || cfg.Agent.Token == "" {
		return nil, errors.New("agent.cluster and agent.token are required")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.Agent.CAFile != "" {
		pem, err := os.ReadFile(cfg.Agent.CAFile)
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", cfg.Agent.CAFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &syncClient{
		url:     strings.TrimSuffix(cfg.Agent.ServerURL, "/"),
		cluster: cfg.Agent.Cluster,
		token:   cfg.Agent.Token,
		http:    &http.Client{Timeout: 20 * time.Second, Transport: transport},
	}, nil
}

func (c *syncClient) sync(ctx context.Context, report *fleet.Report) (*fleet.Desired, error) {
	var desired fleet.Desired
	if err := c.post(ctx, fleet.SyncPath, report, &desired); err != nil {
		return nil, err
	}
	return &desired, nil
}

// post sends a request to noizr and reads the answer into out, unless that is nil
func (c *syncClient) post(ctx context.Context, path string, in, out interface{}) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.cluster, c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerSize))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("noizr answered with status %d: %.200s", resp.StatusCode, answer)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("unreadable answer from noizr: %w", err)
	}
	return nil
}
