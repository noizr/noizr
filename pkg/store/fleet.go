package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"

	"noizr/pkg/fleet"
	"noizr/pkg/tuning"
)

const (
	exceptionsKey = "noizr:exceptions"
	// clusterTokens maps the clusters added in the console to their token hashes
	clusterTokens = "noizr:cluster_tokens"
	// clusterNames holds every cluster that ever reported or was added
	clusterNames  = "noizr:clusters"
	clusterPrefix = "noizr:cluster:"
	sessionPrefix = "noizr:session:"
	loginPrefix   = "noizr:login_failures:"
)

func clusterKey(name string) string { return clusterPrefix + name }

// rulesKey holds the rules that alerted in a cluster, blockedKey the exceptions
// that were taken back there
func rulesKey(name string) string   { return clusterPrefix + name + ":rules" }
func blockedKey(name string) string { return clusterPrefix + name + ":blocked" }

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// NewSecret returns a random token
func NewSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails on supported platforms
	return hex.EncodeToString(b)
}

// ErrExists is returned when a cluster is added twice
var ErrExists = errors.New("the cluster already exists")

// --- Clusters

// AddCluster registers a cluster and returns the token its Falco and agent use.
// Only a hash of the token is stored.
func (s *RedisStore) AddCluster(ctx context.Context, name string) (string, error) {
	token := NewSecret()
	added, err := s.Client.HSetNX(ctx, clusterTokens, name, hashSecret(token)).Result()
	if err != nil {
		return "", err
	}
	if !added {
		return "", ErrExists
	}
	return token, s.Client.SAdd(ctx, clusterNames, name).Err()
}

// RemoveCluster revokes a cluster's token and forgets its state. Its alerts stay.
func (s *RedisStore) RemoveCluster(ctx context.Context, name string) error {
	pipe := s.Client.TxPipeline()
	removed := pipe.HDel(ctx, clusterTokens, name)
	pipe.SRem(ctx, clusterNames, name)
	pipe.Del(ctx, clusterKey(name), rulesKey(name), blockedKey(name),
		containersKey(name), imagesKey(name), summariesKey(name), processesKey(name))
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	if removed.Val() == 0 {
		return ErrNotFound
	}
	return nil
}

// CheckClusterToken reports whether the token belongs to a cluster that was added
// in the console
func (s *RedisStore) CheckClusterToken(ctx context.Context, name, token string) (bool, error) {
	want, err := s.Client.HGet(ctx, clusterTokens, name).Result()
	if err == redis.Nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(hashSecret(token))) == 1, nil
}

// NoteEvent records that a rule alerted in a cluster
func (s *RedisStore) NoteEvent(ctx context.Context, cluster, rule string, now time.Time) error {
	pipe := s.Client.Pipeline()
	pipe.SAdd(ctx, clusterNames, cluster)
	pipe.HSet(ctx, clusterKey(cluster), "last_event", formatTime(now))
	pipe.SAdd(ctx, rulesKey(cluster), rule)
	_, err := pipe.Exec(ctx)
	return err
}

// GetCluster returns what is known about a cluster
func (s *RedisStore) GetCluster(ctx context.Context, name string) (*fleet.Cluster, error) {
	pipe := s.Client.Pipeline()
	state := pipe.HGetAll(ctx, clusterKey(name))
	blocked := pipe.HGetAll(ctx, blockedKey(name))
	removable := pipe.HExists(ctx, clusterTokens, name)
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, err
	}

	values := state.Val()
	cluster := &fleet.Cluster{
		Name:         name,
		LastSync:     parseTime(values["last_sync"]),
		LastEvent:    parseTime(values["last_event"]),
		Blocked:      blocked.Val(),
		Removable:    removable.Val(),
		SentRevision: values["sent_revision"],
	}
	_ = json.Unmarshal([]byte(values["sent"]), &cluster.Sent)
	_ = json.Unmarshal([]byte(values["good"]), &cluster.Good)
	if report := values["report"]; report != "" {
		if err := json.Unmarshal([]byte(report), &cluster.Report); err != nil {
			return nil, err
		}
	}
	return cluster, nil
}

// ListClusters returns all clusters by name
func (s *RedisStore) ListClusters(ctx context.Context) ([]fleet.Cluster, error) {
	names, err := s.ClusterNames(ctx)
	if err != nil {
		return nil, err
	}
	clusters := make([]fleet.Cluster, 0, len(names))
	for _, name := range names {
		cluster, err := s.GetCluster(ctx, name)
		if err != nil {
			return nil, err
		}
		exceptions, desired, err := s.desired(ctx, name, cluster.Blocked)
		if err != nil {
			return nil, err
		}
		cluster.Desired = desired.Revision
		cluster.Exceptions = exceptionIDs(exceptions)
		if cluster.Coverage, err = s.coverage(ctx, name); err != nil {
			return nil, err
		}
		clusters = append(clusters, *cluster)
	}
	return clusters, nil
}

// coverage sums up how much of a cluster noizr can see
func (s *RedisStore) coverage(ctx context.Context, name string) (*fleet.Coverage, error) {
	containers, err := s.GetContainers(ctx, name)
	if err != nil {
		return nil, err
	}
	machines, err := s.ListProcesses(ctx, name, time.Now())
	if err != nil {
		return nil, err
	}
	coverage := &fleet.Coverage{ScannerInstalled: containers.ScannerInstalled, Containers: len(containers.Containers),
		Nodes: len(containers.Nodes), ProcessNodes: len(machines), Problems: containers.Problems}
	for _, c := range containers.Containers {
		if c.ImageKey != "" {
			coverage.Scanned++
		}
	}
	return coverage, nil
}

// Sync stores an agent's report and returns the exceptions its cluster should run
func (s *RedisStore) Sync(ctx context.Context, name string, report *fleet.Report, now time.Time) (*fleet.Desired, error) {
	cluster, err := s.GetCluster(ctx, name)
	if err != nil {
		return nil, err
	}

	if report.Tuning.Revision != "" && report.Tuning.Revision == cluster.SentRevision {
		switch report.Tuning.State {
		case fleet.TuningApplied:
			cluster.Good = cluster.Sent
		case fleet.TuningRolledBack:
			if err := s.block(ctx, cluster, report.Tuning.Message, ""); err != nil {
				return nil, err
			}
		}
	}

	exceptions, desired, err := s.desired(ctx, name, cluster.Blocked)
	if err != nil {
		return nil, err
	}
	reportData, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	sent, _ := json.Marshal(exceptionIDs(exceptions))
	good, _ := json.Marshal(cluster.Good)
	pipe := s.Client.TxPipeline()
	pipe.SAdd(ctx, clusterNames, name)
	pipe.HSet(ctx, clusterKey(name), "last_sync", formatTime(now), "report", reportData,
		"sent", sent, "sent_revision", desired.Revision, "good", good)
	_, err = pipe.Exec(ctx)
	return desired, err
}

func exceptionIDs(exceptions []tuning.Exception) []string {
	ids := make([]string, len(exceptions))
	for i, exception := range exceptions {
		ids[i] = exception.ID
	}
	return ids
}

// RejectTuning takes back exceptions after Falco reported that it cannot load them
func (s *RedisStore) RejectTuning(ctx context.Context, name, message string) error {
	cluster, err := s.GetCluster(ctx, name)
	if err != nil {
		return err
	}
	return s.block(ctx, cluster, "Falco refused to load it", message)
}

// block takes back what broke Falco in a cluster: the exceptions that were new in
// the last revision, or all of them when the same ones had worked before. A
// message that names rules narrows it down to the exceptions of these.
func (s *RedisStore) block(ctx context.Context, cluster *fleet.Cluster, reason, message string) error {
	if message != "" {
		exceptions, err := s.ListExceptions(ctx)
		if err != nil {
			return err
		}
		var named []string
		for _, exception := range exceptions {
			if slices.Contains(cluster.Sent, exception.ID) && strings.Contains(message, "rule '"+exception.Rule+"'") {
				named = append(named, exception.ID)
			}
		}
		if len(named) > 0 {
			cluster.Sent = named
		}
	}
	good := make(map[string]bool, len(cluster.Good))
	for _, id := range cluster.Good {
		good[id] = true
	}
	var suspects []string
	for _, id := range cluster.Sent {
		if !good[id] {
			suspects = append(suspects, id)
		}
	}
	if len(suspects) == 0 {
		suspects = cluster.Sent
	}
	if reason == "" {
		reason = "Falco stopped starting"
	}
	if cluster.Blocked == nil {
		cluster.Blocked = map[string]string{}
	}
	for _, id := range suspects {
		cluster.Blocked[id] = reason
		if err := s.Client.HSet(ctx, blockedKey(cluster.Name), id, reason).Err(); err != nil {
			return err
		}
	}
	return nil
}

// desired selects the exceptions a cluster should run. Falco refuses to start
// with an exception to a rule it does not have, so a cluster only gets those for
// rules that have alerted there.
func (s *RedisStore) desired(ctx context.Context, name string, blocked map[string]string) ([]tuning.Exception, *fleet.Desired, error) {
	all, err := s.ListExceptions(ctx)
	if err != nil {
		return nil, nil, err
	}
	rules, err := s.Client.SMembersMap(ctx, rulesKey(name)).Result()
	if err != nil {
		return nil, nil, err
	}

	var selected []tuning.Exception
	for _, exception := range all {
		_, known := rules[exception.Rule]
		_, taken := blocked[exception.ID]
		if exception.Status == tuning.StatusActive && known && !taken &&
			(exception.Cluster == "" || exception.Cluster == name) {
			selected = append(selected, exception)
		}
	}
	content, revision, err := tuning.Render(selected)
	if err != nil {
		return nil, nil, err
	}
	return selected, &fleet.Desired{Revision: revision, Rules: content}, nil
}

// --- Exceptions

// ListExceptions returns all exceptions, the newest first
func (s *RedisStore) ListExceptions(ctx context.Context) ([]tuning.Exception, error) {
	values, err := s.Client.HVals(ctx, exceptionsKey).Result()
	if err != nil {
		return nil, err
	}
	exceptions := make([]tuning.Exception, len(values))
	for i, value := range values {
		if err := json.Unmarshal([]byte(value), &exceptions[i]); err != nil {
			return nil, err
		}
	}
	sort.Slice(exceptions, func(i, j int) bool {
		if !exceptions[i].CreatedAt.Equal(exceptions[j].CreatedAt) {
			return exceptions[i].CreatedAt.After(exceptions[j].CreatedAt)
		}
		return exceptions[i].ID < exceptions[j].ID
	})
	return exceptions, nil
}

// AddException stores a new exception
func (s *RedisStore) AddException(ctx context.Context, exception tuning.Exception) error {
	data, err := json.Marshal(exception)
	if err != nil {
		return err
	}
	return s.Client.HSet(ctx, exceptionsKey, exception.ID, data).Err()
}

// UpdateException changes an exception. Nothing is stored when change fails.
func (s *RedisStore) UpdateException(ctx context.Context, id string, change func(*tuning.Exception) error) (*tuning.Exception, error) {
	var exception *tuning.Exception
	err := s.Client.Watch(ctx, func(tx *redis.Tx) error {
		var err error
		if exception, err = getException(ctx, tx, id); err != nil {
			return err
		}
		if err := change(exception); err != nil {
			return err
		}
		data, err := json.Marshal(exception)
		if err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.HSet(ctx, exceptionsKey, id, data)
			return nil
		})
		return err
	}, exceptionsKey)
	if err != nil {
		return nil, err
	}
	return exception, nil
}

// DeleteException removes an exception, unless check fails
func (s *RedisStore) DeleteException(ctx context.Context, id string, check func(*tuning.Exception) error) error {
	return s.Client.Watch(ctx, func(tx *redis.Tx) error {
		exception, err := getException(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := check(exception); err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.HDel(ctx, exceptionsKey, id)
			return nil
		})
		return err
	}, exceptionsKey)
}

func getException(ctx context.Context, tx *redis.Tx, id string) (*tuning.Exception, error) {
	value, err := tx.HGet(ctx, exceptionsKey, id).Result()
	if err == redis.Nil {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var exception tuning.Exception
	return &exception, json.Unmarshal([]byte(value), &exception)
}

// Unblock lets every cluster try an exception again
func (s *RedisStore) Unblock(ctx context.Context, id string) error {
	names, err := s.Client.SMembers(ctx, clusterNames).Result()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := s.Client.HDel(ctx, blockedKey(name), id).Err(); err != nil {
			return err
		}
	}
	return nil
}

// --- Console sessions

// CreateSession logs a user in and returns the session's token
func (s *RedisStore) CreateSession(ctx context.Context, user string, ttl time.Duration) (string, error) {
	token := NewSecret()
	return token, s.Client.Set(ctx, sessionPrefix+hashSecret(token), user, ttl).Err()
}

// SessionUser returns who a session belongs to, or "" when it is not valid
func (s *RedisStore) SessionUser(ctx context.Context, token string) (string, error) {
	user, err := s.Client.Get(ctx, sessionPrefix+hashSecret(token)).Result()
	if err == redis.Nil {
		return "", nil
	}
	return user, err
}

// DeleteSession logs a session out
func (s *RedisStore) DeleteSession(ctx context.Context, token string) error {
	return s.Client.Del(ctx, sessionPrefix+hashSecret(token)).Err()
}

// CountLogin counts an attempt to log in and returns how many there were from
// this address in the last minute
func (s *RedisStore) CountLogin(ctx context.Context, address string) (int64, error) {
	key := loginPrefix + address
	pipe := s.Client.TxPipeline()
	count := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, time.Minute)
	_, err := pipe.Exec(ctx)
	return count.Val(), err
}
