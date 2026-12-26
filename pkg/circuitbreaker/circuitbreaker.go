package circuitbreaker

import (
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
	count int // Failures in a row, or successes in a row while half-open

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

// ErrOpen is returned by Execute while calls are being held back
var ErrOpen = errors.New("circuit breaker is open")

// Execute runs a function with circuit breaker protection
func (cb *CircuitBreaker) Execute(fn func() error) error {
	if !cb.allow() {
		return ErrOpen
	}

	err := fn()
	cb.recordResult(err)
	return err
}

// allow reports whether a call may go ahead. Once the timeout of an open breaker
// has passed, it moves to half-open to let trial calls through.
func (cb *CircuitBreaker) allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state != Open {
		return true
	}
	if time.Since(cb.lastFailure) < cb.timeout {
		return false
	}
	cb.setState(HalfOpen)
	return true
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

	if err != nil {
		cb.lastFailure = time.Now()
		cb.count++
		if cb.state == HalfOpen || cb.count >= cb.failureThreshold {
			cb.setState(Open)
		}
		return
	}

	cb.lastSuccess = time.Now()
	if cb.state == Closed {
		cb.count = 0
		return
	}
	cb.count++
	if cb.count >= cb.successThreshold {
		cb.setState(Closed)
	}
}

// setState moves to a new state and starts counting afresh
func (cb *CircuitBreaker) setState(state State) {
	if cb.state == state {
		return
	}
	oldState := cb.state
	cb.state = state
	cb.count = 0
	if cb.onStateChange != nil {
		cb.onStateChange(oldState, state)
	}
}
