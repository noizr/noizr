package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"noizr/pkg/app"
	"noizr/pkg/config"
	"noizr/pkg/health"
	"noizr/pkg/inventory"
	"noizr/pkg/logger"
	"noizr/pkg/metrics"
	"noizr/pkg/redact"
)

const (
	processInterval = time.Minute
	// maxProcesses limits how many different processes one machine reports
	maxProcesses = 5000
	maxCmdline   = 512
	// maxCmdlineRead is higher, because a password that starts before the cut has
	// to be recognized
	maxCmdlineRead = 16 << 10
)

// watchProcesses reports the processes of this machine until it is stopped
func watchProcesses(cfg *config.Config, client *syncClient) {
	log := logger.Logger
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var connected atomic.Bool
	go app.Serve(cfg, app.NewRouter(cfg, health.NewChecker("noizr", func(context.Context) error {
		if !connected.Load() {
			return errors.New("the last report failed")
		}
		return nil
	}, nil)))

	log.Infof("Reporting the processes of %s in cluster %s to %s", cfg.Agent.Node, cfg.Agent.Cluster, cfg.Agent.ServerURL)
	for {
		wait := processInterval
		processes, err := readProcesses(cfg.Agent.ProcPath)
		if err == nil {
			message := &inventory.Processes{Node: cfg.Agent.Node, Processes: processes}
			if len(processes) > maxProcesses {
				message.Processes, message.Truncated = processes[:maxProcesses], true
			}
			err = client.post(ctx, inventory.ProcessesPath, message, nil)
		}
		connected.Store(err == nil)
		if err != nil && ctx.Err() == nil {
			log.Errorf("Failed to report the processes: %v", err)
			metrics.RecordError("agent", "processes")
			wait = retryInterval
		}
		select {
		case <-ctx.Done():
			log.Info("Agent exiting")
			return
		case <-time.After(wait):
		}
	}
}

// containerID matches a container in the path of a control group. The last one
// counts, because containers can be nested.
var containerID = regexp.MustCompile(`[0-9a-f]{64}`)

const (
	kernelThreads = 2 // the process that starts all threads of the kernel
	deletedSuffix = " (deleted)"
)

// readProcesses returns the running programs. Processes that are alike are counted
// once.
func readProcesses(proc string) ([]inventory.Process, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	counts := map[inventory.Process]int{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if process, ok := readProcess(filepath.Join(proc, entry.Name()), pid); ok {
			counts[process]++
		}
	}
	processes := make([]inventory.Process, 0, len(counts))
	for process, count := range counts {
		process.Count = count
		processes = append(processes, process)
	}
	slices.SortFunc(processes, func(a, b inventory.Process) int {
		return cmp.Or(cmp.Compare(a.ContainerID, b.ContainerID), cmp.Compare(a.Exe, b.Exe),
			cmp.Compare(a.Name, b.Name), cmp.Compare(a.Cmdline, b.Cmdline), cmp.Compare(a.UID, b.UID))
	})
	return processes, nil
}

// readProcess returns false for processes that ended and threads of the kernel
func readProcess(dir string, pid int) (inventory.Process, bool) {
	var process inventory.Process
	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return process, false
	}
	for _, line := range strings.Split(string(status), "\n") {
		key, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			process.Name = strings.ToValidUTF8(value, "�")
		case "State":
			if strings.HasPrefix(value, "Z") || strings.HasPrefix(value, "X") {
				return process, false
			}
		case "PPid":
			// Inside a machine that is itself a container, 2 is an ordinary process
			if parent, _ := strconv.Atoi(value); parent == kernelThreads || pid == kernelThreads {
				if _, err := os.Readlink(filepath.Join(dir, "exe")); err != nil {
					return process, false
				}
			}
		case "Uid":
			if fields := strings.Fields(value); len(fields) > 1 { // real, effective, …
				process.UID, _ = strconv.Atoi(fields[1])
			}
		}
	}

	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		process.Exe, process.Deleted = strings.CutSuffix(strings.ToValidUTF8(exe, "�"), deletedSuffix)
	}
	if process.Exe == "/pause" { // only holds the namespaces of a pod
		return process, false
	}
	if cmdline, err := readStart(filepath.Join(dir, "cmdline"), maxCmdlineRead); err == nil {
		text := string(bytes.ReplaceAll(bytes.TrimRight(cmdline, "\x00"), []byte{0}, []byte{' '}))
		// Masked before it is cut, so that no half of a password is missed
		text = redact.String(strings.ToValidUTF8(text, "�"))
		process.Cmdline = truncate(text, maxCmdline)
	}
	if group, err := os.ReadFile(filepath.Join(dir, "cgroup")); err == nil {
		if ids := containerID.FindAllString(string(group), -1); len(ids) > 0 {
			process.ContainerID = ids[len(ids)-1]
		}
	}
	return process, true
}

// readStart reads at most limit bytes of a file
func readStart(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}

func truncate(s string, limit int) string {
	if runes := []rune(s); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return s
}
