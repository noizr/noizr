package circuitbreaker

import (
	"context"
	"errors"
	"sync"
	"time"
)

// State represents the circuit breaker state
type State int

const (
	Closed State = iota
	Open
	HalfOpen
)

// String returns the string representation of the state
func (s State) String() string {
	switch s {
	case Closed:
		return "closed"
	case Open:
		return "open"
	case HalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

// CircuitBreaker implements the circuit breaker pattern
type CircuitBreaker struct {
	mu sync.RWMutex

	// Configuration
	failureThreshold int           // Number of failures before opening
	timeout          time.Duration // Time to wait before trying half-open
	successThreshold int           // Number of successes to close again

	// State
	state State
	count int // Current failure count

	// Timing
	lastFailure time.Time
	lastSuccess time.Time

	// Callbacks
	onStateChange func(from, to State)
}

// New creates a new circuit breaker
func New(failureThreshold int, timeout time.Duration, successThreshold int) *CircuitBreaker {
	return &CircuitBreaker{
		failureThreshold: failureThreshold,
		timeout:          timeout,
		successThreshold: successThreshold,
		state:            Closed,
	}
}

// OnStateChange sets a callback for state changes
func (cb *CircuitBreaker) OnStateChange(callback func(from, to State)) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.onStateChange = callback
}

// Execute runs a function with circuit breaker protection
func (cb *CircuitBreaker) Execute(ctx context.Context, fn func() error) error {
	if !cb.Ready() {
		return errors.New("circuit breaker is open")
	}

	err := fn()
	cb.recordResult(err)
	return err
}

// Ready checks if the circuit breaker is ready to execute
func (cb *CircuitBreaker) Ready() bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	switch cb.state {
	case Closed:
		return true
	case Open:
		return time.Since(cb.lastFailure) >= cb.timeout
	case HalfOpen:
		return true
	default:
		return false
	}
}

// GetState returns the current state
func (cb *CircuitBreaker) GetState() State {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return cb.state
}

// recordResult records the result of an operation
func (cb *CircuitBreaker) recordResult(err error) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	oldState := cb.state

	if err != nil {
		cb.recordFailure()
	} else {
		cb.recordSuccess()
	}

	// Notify state change if needed
	if cb.state != oldState && cb.onStateChange != nil {
		cb.onStateChange(oldState, cb.state)
	}
}

// recordFailure records a failure
func (cb *CircuitBreaker) recordFailure() {
	cb.lastFailure = time.Now()
	cb.count++

	switch cb.state {
	case Closed:
		if cb.count >= cb.failureThreshold {
			cb.state = Open
		}
	case HalfOpen:
		cb.state = Open
		cb.count = 1
	}
}

// recordSuccess records a success
func (cb *CircuitBreaker) recordSuccess() {
	cb.lastSuccess = time.Now()
	cb.count = 0

	switch cb.state {
	case HalfOpen:
		cb.state = Closed
	case Closed:
		// Already closed, just reset count
		cb.count = 0
	}
}

// ForceOpen forces the circuit breaker to open
func (cb *CircuitBreaker) ForceOpen() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	oldState := cb.state
	cb.state = Open
	cb.lastFailure = time.Now()

	if cb.onStateChange != nil {
		cb.onStateChange(oldState, cb.state)
	}
}

// ForceClose forces the circuit breaker to close
func (cb *CircuitBreaker) ForceClose() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	oldState := cb.state
	cb.state = Closed
	cb.count = 0

	if cb.onStateChange != nil {
		cb.onStateChange(oldState, cb.state)
	}
}

// GetStats returns circuit breaker statistics
func (cb *CircuitBreaker) GetStats() map[string]interface{} {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	return map[string]interface{}{
		"state":         cb.state.String(),
		"failure_count": cb.count,
		"last_failure":  cb.lastFailure,
		"last_success":  cb.lastSuccess,
		"timeout":       cb.timeout,
	}
}
