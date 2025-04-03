package store

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/go-redis/redis/v8"
	"noizr/pkg/logger"
	"noizr/pkg/models"
	"strings"
	"time"
)

// RedisStore implements the event store using Redis
type RedisStore struct {
	Client *redis.Client
}

const (
	rawEventsStream    = "noizr:events:raw"
	processedEventsSet = "noizr:events:processed"
	newEventsChannel   = "noizr:events:processed:new"
	processorGroup     = "noizr:processor-group"
	processorName      = "processor-1"  // Can be dynamic based on hostname
	EnrichedEventsKey   = "noizr:enriched_events"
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
		return nil, err
	}
	
	// Create consumer group if it doesn't exist
	// MKSTREAM creates the stream if it doesn't exist
	err := client.XGroupCreateMkStream(ctx, rawEventsStream, processorGroup, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		// BUSYGROUP means the group already exists, which is fine
		return nil, fmt.Errorf("failed to create consumer group: %w", err)
	}
	
	return &RedisStore{Client: client}, nil
}

// AddRawEvent adds a raw event to the stream
func (s *RedisStore) AddRawEvent(ctx context.Context, event models.FalcoEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	
	// Add to Redis stream
	return s.Client.XAdd(ctx, &redis.XAddArgs{
		Stream: rawEventsStream,
		Values: map[string]interface{}{
			"data": data,
		},
	}).Err()
}

// GetNewEvents retrieves new events from the stream using consumer group
func (s *RedisStore) GetNewEvents(ctx context.Context) ([]models.FalcoEvent, error) {
	// Read new events from the stream using consumer group
	// The ">" special ID means "all messages that were not delivered to this consumer"
	streams, err := s.Client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    processorGroup,
		Consumer: processorName,
		Streams:  []string{rawEventsStream, ">"},
		Count:    10, // Process up to 10 events at a time
		Block:    0,  // 0 means we'll wait indefinitely
	}).Result()
	
	if err != nil && err != redis.Nil {
		return nil, err
	}
	
	// No new messages
	if err == redis.Nil || len(streams) == 0 || len(streams[0].Messages) == 0 {
		return nil, nil
	}
	
	events := make([]models.FalcoEvent, 0, len(streams[0].Messages))
	for _, msg := range streams[0].Messages {
		if data, ok := msg.Values["data"].(string); ok {
			var event models.FalcoEvent
			if err := json.Unmarshal([]byte(data), &event); err != nil {
				logger.Logger.Errorf("Failed to unmarshal event: %v", err)
				continue
			}
			event.StreamID = msg.ID // Store the stream ID for acknowledgment
			events = append(events, event)
		}
	}
	
	return events, nil
}

// StoreProcessedEvent stores a processed/enriched event
func (s *RedisStore) StoreProcessedEvent(ctx context.Context, event models.EnrichedEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	
	// Store in Redis
	return s.Client.LPush(ctx, EnrichedEventsKey, data).Err()
}

// GetProcessedEvent retrieves a processed event by ID
func (s *RedisStore) GetProcessedEvent(ctx context.Context, id string) (*models.EnrichedEvent, error) {
	data, err := s.Client.HGet(ctx, processedEventsSet, id).Result()
	if err != nil {
		return nil, err
	}
	
	var event models.EnrichedEvent
	if err := json.Unmarshal([]byte(data), &event); err != nil {
		return nil, err
	}
	
	return &event, nil
}

// AcknowledgeEvents acknowledges processed events
func (s *RedisStore) AcknowledgeEvents(ctx context.Context, streamIDs []string) error {
	if len(streamIDs) == 0 {
		return nil
	}
	
	// Acknowledge processing of messages
	return s.Client.XAck(ctx, rawEventsStream, processorGroup, streamIDs...).Err()
}

// Close closes the Redis connection
func (s *RedisStore) Close() error {
	return s.Client.Close()
}

// Helper function to format time as Redis stream ID
func formatRedisStreamID(t time.Time) string {
	// Redis stream IDs should be in the format: millisecond timestamp-sequence
	// For range queries, we just need the timestamp part
	return fmt.Sprintf("%d", t.UnixMilli())
}

// PopEnrichedEvent blocks up to `block` duration waiting for a new enriched event
func (r *RedisStore) PopEnrichedEvent(ctx context.Context, block time.Duration) (string, error) {
	// BRPOP returns [key, value] or nil on timeout
	res, err := r.Client.BRPop(ctx, block, EnrichedEventsKey).Result()
	if err == redis.Nil { // timeout
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(res) != 2 {
		return "", fmt.Errorf("unexpected BRPOP reply: %#v", res)
	}
	return res[1], nil
} 