package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"

	"noizr/pkg/logger"
	"noizr/pkg/models"
)

// RedisStore implements the event store using Redis
type RedisStore struct {
	Client *redis.Client
}

const (
	rawEventsStream = "noizr:events:raw"
	processorGroup  = "noizr:processor-group"
	// processorName is fixed so that a restarted processor finds the events its
	// predecessor had read but not finished. It implies one processor at a time.
	processorName     = "processor-1"
	readBatchSize     = 100
	EnrichedEventsKey = "noizr:enriched_events"
	// forwardingKey holds enriched events that are being delivered
	forwardingKey = "noizr:enriched_events:forwarding"
)

// NewRedisStore creates a new Redis store
func NewRedisStore(address, password string, db int) (*RedisStore, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     address,
		Password: password,
		DB:       db,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		client.Close()
		return nil, err
	}

	// Create consumer group if it doesn't exist
	// MKSTREAM creates the stream if it doesn't exist
	err := client.XGroupCreateMkStream(ctx, rawEventsStream, processorGroup, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		// BUSYGROUP means the group already exists, which is fine
		client.Close()
		return nil, fmt.Errorf("failed to create consumer group: %w", err)
	}

	return &RedisStore{Client: client}, nil
}

// Ping checks that Redis answers
func (s *RedisStore) Ping(ctx context.Context) error {
	return s.Client.Ping(ctx).Err()
}

// AddRawEvent adds a raw event to the stream
func (s *RedisStore) AddRawEvent(ctx context.Context, event models.FalcoEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	return s.Client.XAdd(ctx, &redis.XAddArgs{
		Stream: rawEventsStream,
		Values: map[string]interface{}{
			"data": data,
		},
	}).Err()
}

// GetNewEvents waits up to block for events that no processor has read yet.
// They stay pending in Redis until AcknowledgeEvents is called.
func (s *RedisStore) GetNewEvents(ctx context.Context, block time.Duration) ([]models.FalcoEvent, error) {
	events, _, err := s.readEvents(ctx, ">", block)
	return events, err
}

// GetUnfinishedEvents returns the events that an earlier run of the processor
// read but never acknowledged
func (s *RedisStore) GetUnfinishedEvents(ctx context.Context) ([]models.FalcoEvent, error) {
	var all []models.FalcoEvent
	for lastID := "0"; ; {
		events, next, err := s.readEvents(ctx, lastID, -1)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return all, nil
		}
		all = append(all, events...)
		lastID = next
	}
}

// readEvents reads one batch after the given stream ID and also returns the ID
// of the last message in it, or "" when there was none
func (s *RedisStore) readEvents(ctx context.Context, after string, block time.Duration) ([]models.FalcoEvent, string, error) {
	streams, err := s.Client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    processorGroup,
		Consumer: processorName,
		Streams:  []string{rawEventsStream, after},
		Count:    readBatchSize,
		Block:    block,
	}).Result()
	if err == redis.Nil {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if len(streams) == 0 || len(streams[0].Messages) == 0 {
		return nil, "", nil
	}

	messages := streams[0].Messages
	events := make([]models.FalcoEvent, 0, len(messages))
	var unreadable []string
	for _, msg := range messages {
		data, _ := msg.Values["data"].(string)
		var event models.FalcoEvent
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			logger.Logger.Errorf("Discarding unreadable event %s: %v", msg.ID, err)
			unreadable = append(unreadable, msg.ID)
			continue
		}
		event.StreamID = msg.ID // Store the stream ID for acknowledgment
		events = append(events, event)
	}
	if err := s.AcknowledgeEvents(ctx, unreadable); err != nil {
		logger.Logger.Errorf("Failed to discard unreadable events: %v", err)
	}

	return events, messages[len(messages)-1].ID, nil
}

// AcknowledgeEvents marks events as finished and removes them from the stream
func (s *RedisStore) AcknowledgeEvents(ctx context.Context, streamIDs []string) error {
	if len(streamIDs) == 0 {
		return nil
	}

	pipe := s.Client.TxPipeline()
	pipe.XAck(ctx, rawEventsStream, processorGroup, streamIDs...)
	pipe.XDel(ctx, rawEventsStream, streamIDs...)
	_, err := pipe.Exec(ctx)
	return err
}

// StoreProcessedEvent queues an enriched event for the forwarder. A keep above
// zero limits the queue to that many of the newest events.
func (s *RedisStore) StoreProcessedEvent(ctx context.Context, event models.EnrichedEvent, keep int64) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	pipe := s.Client.TxPipeline()
	pipe.LPush(ctx, EnrichedEventsKey, data)
	if keep > 0 {
		pipe.LTrim(ctx, EnrichedEventsKey, 0, keep-1)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// PopEnrichedEvent waits up to block for the oldest enriched event. The event is
// kept aside until FinishForwarding or RequeueEnrichedEvent is called, so it
// survives a crash in between.
func (s *RedisStore) PopEnrichedEvent(ctx context.Context, block time.Duration) (string, error) {
	raw, err := s.Client.BRPopLPush(ctx, EnrichedEventsKey, forwardingKey, block).Result()
	if err == redis.Nil { // timeout
		return "", nil
	}
	return raw, err
}

// FinishForwarding drops an event that was delivered
func (s *RedisStore) FinishForwarding(ctx context.Context, raw string) error {
	return s.Client.LRem(ctx, forwardingKey, 1, raw).Err()
}

// RequeueEnrichedEvent puts an undelivered event back, behind the waiting ones
func (s *RedisStore) RequeueEnrichedEvent(ctx context.Context, raw string) error {
	pipe := s.Client.TxPipeline()
	pipe.LRem(ctx, forwardingKey, 1, raw)
	pipe.LPush(ctx, EnrichedEventsKey, raw)
	_, err := pipe.Exec(ctx)
	return err
}

// RecoverForwarding requeues events that an earlier run of the forwarder took
// but never finished delivering
func (s *RedisStore) RecoverForwarding(ctx context.Context) error {
	for {
		err := s.Client.RPopLPush(ctx, forwardingKey, EnrichedEventsKey).Err()
		if err == redis.Nil {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// QueueSizes returns how many raw and enriched events are waiting
func (s *RedisStore) QueueSizes(ctx context.Context) (raw, enriched int64, err error) {
	pipe := s.Client.Pipeline()
	rawLen := pipe.XLen(ctx, rawEventsStream)
	enrichedLen := pipe.LLen(ctx, EnrichedEventsKey)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, 0, err
	}
	return rawLen.Val(), enrichedLen.Val(), nil
}

// Close closes the Redis connection
func (s *RedisStore) Close() error {
	return s.Client.Close()
}
