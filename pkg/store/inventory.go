package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/go-redis/redis/v8"

	"noizr/pkg/inventory"
)

// Keys of what runs in a cluster. Images and their summaries are hashes by the
// image's key, processes a hash by machine.
func containersKey(name string) string { return clusterPrefix + name + ":containers" }
func imagesKey(name string) string     { return clusterPrefix + name + ":images" }
func summariesKey(name string) string  { return clusterPrefix + name + ":image_summaries" }
func processesKey(name string) string  { return clusterPrefix + name + ":processes" }

// processesMaxAge is after how long a machine's processes no longer count as running
const processesMaxAge = 10 * time.Minute

// SaveContainers stores what runs in a cluster and returns the images whose current
// scan is missing. Images nothing uses any more are dropped.
func (s *RedisStore) SaveContainers(ctx context.Context, cluster string, containers *inventory.Containers) ([]string, error) {
	previous, err := s.GetContainers(ctx, cluster)
	if err != nil {
		return nil, err
	}
	summaries, err := s.ImageSummaries(ctx, cluster)
	if err != nil {
		return nil, err
	}
	nodes, err := s.Client.HKeys(ctx, processesKey(cluster)).Result()
	if err != nil {
		return nil, err
	}

	// The scanner deletes old reports before it scans again. Keep the last result
	// for as long as the container runs.
	known := map[string]string{}
	for _, c := range previous.Containers {
		known[c.ID] = c.ImageKey
	}
	used := map[string]bool{}
	for i := range containers.Containers {
		c := &containers.Containers[i]
		if c.ImageKey == "" && c.ID != "" {
			if _, stored := summaries[known[c.ID]]; stored {
				c.ImageKey = known[c.ID]
			}
		}
		used[c.ImageKey] = true
	}

	missing := []string{}
	for _, image := range containers.Images {
		if used[image.Key] && summaries[image.Key].Version != image.Version {
			missing = append(missing, image.Key)
		}
	}
	data, err := json.Marshal(containers)
	if err != nil {
		return nil, err
	}
	pipe := s.Client.TxPipeline()
	pipe.Set(ctx, containersKey(cluster), data, 0)
	for key := range summaries {
		if !used[key] {
			pipe.HDel(ctx, imagesKey(cluster), key)
			pipe.HDel(ctx, summariesKey(cluster), key)
		}
	}
	for _, node := range nodes {
		if !slices.Contains(containers.Nodes, node) {
			pipe.HDel(ctx, processesKey(cluster), node)
		}
	}
	_, err = pipe.Exec(ctx)
	return missing, err
}

// GetContainers returns what runs in a cluster, as last reported
func (s *RedisStore) GetContainers(ctx context.Context, cluster string) (*inventory.Containers, error) {
	containers := &inventory.Containers{}
	data, err := s.Client.Get(ctx, containersKey(cluster)).Bytes()
	if err == redis.Nil {
		return containers, nil
	}
	if err != nil {
		return nil, err
	}
	return containers, json.Unmarshal(data, containers)
}

// SaveImage stores the scan of an image
func (s *RedisStore) SaveImage(ctx context.Context, cluster string, image *inventory.Image) error {
	data, err := json.Marshal(image)
	if err != nil {
		return err
	}
	summary, err := json.Marshal(image.Summary)
	if err != nil {
		return err
	}
	pipe := s.Client.TxPipeline()
	pipe.HSet(ctx, imagesKey(cluster), image.Key, data)
	pipe.HSet(ctx, summariesKey(cluster), image.Key, summary)
	_, err = pipe.Exec(ctx)
	return err
}

// GetImage returns the scan of an image, or nil when there is none
func (s *RedisStore) GetImage(ctx context.Context, cluster, key string) (*inventory.Image, error) {
	if key == "" {
		return nil, nil
	}
	data, err := s.Client.HGet(ctx, imagesKey(cluster), key).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var image inventory.Image
	return &image, json.Unmarshal(data, &image)
}

// ImageSummaries returns the scans of a cluster's images, without vulnerabilities
func (s *RedisStore) ImageSummaries(ctx context.Context, cluster string) (map[string]inventory.Summary, error) {
	values, err := s.Client.HGetAll(ctx, summariesKey(cluster)).Result()
	if err != nil {
		return nil, err
	}
	summaries := make(map[string]inventory.Summary, len(values))
	for key, value := range values {
		var summary inventory.Summary
		if err := json.Unmarshal([]byte(value), &summary); err != nil {
			return nil, err
		}
		summaries[key] = summary
	}
	return summaries, nil
}

// SaveProcesses stores what runs on a machine
func (s *RedisStore) SaveProcesses(ctx context.Context, cluster string, processes *inventory.Processes) error {
	data, err := json.Marshal(processes)
	if err != nil {
		return err
	}
	return s.Client.HSet(ctx, processesKey(cluster), processes.Node, data).Err()
}

// ListProcesses returns what runs on the machines of a cluster that still report
func (s *RedisStore) ListProcesses(ctx context.Context, cluster string, now time.Time) ([]inventory.Processes, error) {
	values, err := s.Client.HGetAll(ctx, processesKey(cluster)).Result()
	if err != nil {
		return nil, err
	}
	machines := []inventory.Processes{}
	for _, value := range values {
		var machine inventory.Processes
		if err := json.Unmarshal([]byte(value), &machine); err != nil {
			return nil, err
		}
		if now.Sub(machine.ReportedAt) < processesMaxAge {
			machines = append(machines, machine)
		}
	}
	return machines, nil
}

// ClusterNames returns the names of all clusters
func (s *RedisStore) ClusterNames(ctx context.Context) ([]string, error) {
	names, err := s.Client.SMembers(ctx, clusterNames).Result()
	slices.Sort(names)
	return names, err
}
