package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/go-redis/redis/v8"

	"noizr/pkg/models"
)

// ErrNotFound is returned for an alert, exception or cluster that does not exist
var ErrNotFound = errors.New("not found")

const (
	// alertIndex sorts the alert IDs by when their events last occurred
	alertIndex     = "noizr:alerts"
	alertPrefix    = "noizr:alert:"
	seenPrefix     = "noizr:seen:"
	loadBatchSize  = 500
	trimBatchLimit = 1000
)

// Fields of an alert's hash. Counters and the review state are separate fields,
// so that the processor and the console never overwrite each other's changes.
const (
	fieldData     = "data"
	fieldEvents   = "events"
	fieldCount    = "count"
	fieldLastSeen = "last_seen"
	fieldStatus   = "status"
	fieldStatusBy = "status_by"
	fieldStatusAt = "status_at"
)

var summaryFields = []string{fieldData, fieldCount, fieldLastSeen, fieldStatus, fieldStatusBy, fieldStatusAt}

// Result is a finished analysis
type Result struct {
	Alert models.EnrichedEvent
	// Forward queues the alert for the forwarder. A QueueLimit above zero keeps
	// only that many of the newest queued alerts.
	Forward    bool
	QueueLimit int64
	// Fingerprints are remembered for RepeatWindow, so that repeats of the events
	// can be added to the alert
	Fingerprints []string
	RepeatWindow time.Duration
	// StreamIDs are the raw events that are now finished
	StreamIDs []string
}

// SaveResult adds an alert to the history, queues it and finishes its events, all
// or nothing
func (s *RedisStore) SaveResult(ctx context.Context, r Result) error {
	events, err := json.Marshal(r.Alert.OriginalEvents)
	if err != nil {
		return err
	}
	summary := r.Alert
	summary.OriginalEvents = nil
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	queued, err := json.Marshal(r.Alert)
	if err != nil {
		return err
	}

	pipe := s.Client.TxPipeline()
	pipe.HSet(ctx, alertPrefix+r.Alert.ID,
		fieldData, data,
		fieldEvents, events,
		fieldCount, r.Alert.EventCount,
		fieldLastSeen, formatTime(r.Alert.CreatedAt),
		fieldStatus, models.StatusOpen)
	pipe.ZAdd(ctx, alertIndex, &redis.Z{Score: score(r.Alert.CreatedAt), Member: r.Alert.ID})
	if r.Forward {
		pipe.LPush(ctx, EnrichedEventsKey, queued)
		if r.QueueLimit > 0 {
			pipe.LTrim(ctx, EnrichedEventsKey, 0, r.QueueLimit-1)
		}
	}
	if r.RepeatWindow > 0 {
		for _, fingerprint := range r.Fingerprints {
			pipe.Set(ctx, seenPrefix+fingerprint, r.Alert.ID, r.RepeatWindow)
		}
	}
	acknowledge(ctx, pipe, r.StreamIDs)
	_, err = pipe.Exec(ctx)
	return err
}

// FindRepeated returns the alert that already covers all the given events, or ""
// when there is none. An alert someone resolved no longer covers new events.
func (s *RedisStore) FindRepeated(ctx context.Context, fingerprints []string) (string, error) {
	if len(fingerprints) == 0 {
		return "", nil
	}
	keys := make([]string, len(fingerprints))
	for i, fingerprint := range fingerprints {
		keys[i] = seenPrefix + fingerprint
	}
	values, err := s.Client.MGet(ctx, keys...).Result()
	if err != nil {
		return "", err
	}
	id, _ := values[0].(string)
	for _, value := range values {
		if other, _ := value.(string); other == "" || other != id {
			return "", nil
		}
	}

	status, err := s.Client.HGet(ctx, alertPrefix+id, fieldStatus).Result()
	if err == redis.Nil || status == models.StatusResolved {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// AddRepeats counts more occurrences of an alert's events and finishes them
func (s *RedisStore) AddRepeats(ctx context.Context, id string, count int, now time.Time, streamIDs []string) error {
	pipe := s.Client.TxPipeline()
	pipe.HIncrBy(ctx, alertPrefix+id, fieldCount, int64(count))
	pipe.HSet(ctx, alertPrefix+id, fieldLastSeen, formatTime(now))
	pipe.ZAdd(ctx, alertIndex, &redis.Z{Score: score(now), Member: id})
	acknowledge(ctx, pipe, streamIDs)
	_, err := pipe.Exec(ctx)
	return err
}

// ListAlerts returns the alerts without their events, the latest first. A limit
// of zero means all.
func (s *RedisStore) ListAlerts(ctx context.Context, limit int64) ([]models.Alert, error) {
	return s.loadAlerts(ctx, limit, summaryFields)
}

// ListAlertsWithEvents returns the alerts including their events, the latest first
func (s *RedisStore) ListAlertsWithEvents(ctx context.Context, limit int64) ([]models.Alert, error) {
	return s.loadAlerts(ctx, limit, append([]string{fieldEvents}, summaryFields...))
}

func (s *RedisStore) loadAlerts(ctx context.Context, limit int64, fields []string) ([]models.Alert, error) {
	ids, err := s.Client.ZRevRange(ctx, alertIndex, 0, limit-1).Result()
	if err != nil {
		return nil, err
	}

	alerts := make([]models.Alert, 0, len(ids))
	for len(ids) > 0 {
		batch := ids[:min(len(ids), loadBatchSize)]
		ids = ids[len(batch):]

		pipe := s.Client.Pipeline()
		replies := make([]*redis.SliceCmd, len(batch))
		for i, id := range batch {
			replies[i] = pipe.HMGet(ctx, alertPrefix+id, fields...)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return nil, err
		}
		for _, reply := range replies {
			values := make(map[string]string, len(fields))
			for i, value := range reply.Val() {
				if text, ok := value.(string); ok {
					values[fields[i]] = text
				}
			}
			alert, err := decodeAlert(values)
			if errors.Is(err, ErrNotFound) { // trimmed in the meantime
				continue
			}
			if err != nil {
				return nil, err
			}
			alerts = append(alerts, *alert)
		}
	}
	return alerts, nil
}

// GetAlert returns an alert with its events
func (s *RedisStore) GetAlert(ctx context.Context, id string) (*models.Alert, error) {
	values, err := s.Client.HGetAll(ctx, alertPrefix+id).Result()
	if err != nil {
		return nil, err
	}
	return decodeAlert(values)
}

func decodeAlert(values map[string]string) (*models.Alert, error) {
	if values[fieldData] == "" {
		return nil, ErrNotFound
	}
	var alert models.Alert
	if err := json.Unmarshal([]byte(values[fieldData]), &alert.EnrichedEvent); err != nil {
		return nil, fmt.Errorf("unreadable alert: %w", err)
	}
	if events := values[fieldEvents]; events != "" {
		if err := json.Unmarshal([]byte(events), &alert.OriginalEvents); err != nil {
			return nil, fmt.Errorf("unreadable events of alert %s: %w", alert.ID, err)
		}
	}
	if count, err := strconv.Atoi(values[fieldCount]); err == nil {
		alert.EventCount = count
	}
	alert.LastSeen = alert.CreatedAt
	if t := parseTime(values[fieldLastSeen]); t != nil {
		alert.LastSeen = *t
	}
	alert.Status = values[fieldStatus]
	alert.StatusBy = values[fieldStatusBy]
	alert.StatusAt = parseTime(values[fieldStatusAt])
	return &alert, nil
}

// SetAlertStatus records a person's review of an alert
func (s *RedisStore) SetAlertStatus(ctx context.Context, id, status, by string, now time.Time) error {
	key := alertPrefix + id
	// The watch keeps a trimmed alert from coming back as an empty one
	return s.Client.Watch(ctx, func(tx *redis.Tx) error {
		exists, err := tx.Exists(ctx, key).Result()
		if err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.HSet(ctx, key, fieldStatus, status, fieldStatusBy, by, fieldStatusAt, formatTime(now))
			return nil
		})
		return err
	}, key)
}

// TrimAlerts removes the alerts that were last seen before the given time, and
// the oldest ones beyond maxAlerts
func (s *RedisStore) TrimAlerts(ctx context.Context, before time.Time, maxAlerts int64) error {
	old, err := s.Client.ZRangeByScore(ctx, alertIndex, &redis.ZRangeBy{
		Min: "-inf", Max: fmt.Sprintf("(%f", score(before)), Count: trimBatchLimit}).Result()
	if err != nil {
		return err
	}
	total, err := s.Client.ZCard(ctx, alertIndex).Result()
	if err != nil {
		return err
	}
	if excess := total - maxAlerts; excess > int64(len(old)) {
		old, err = s.Client.ZRange(ctx, alertIndex, 0, min(excess, trimBatchLimit)-1).Result()
		if err != nil {
			return err
		}
	}
	if len(old) == 0 {
		return nil
	}

	pipe := s.Client.TxPipeline()
	for _, id := range old {
		pipe.ZRem(ctx, alertIndex, id)
		pipe.Del(ctx, alertPrefix+id)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func score(t time.Time) float64 { return float64(t.UnixMilli()) }

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}
