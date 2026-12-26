package circuitbreaker

import (
	"errors"
	"testing"
	"time"
)

func TestOpensAndRecovers(t *testing.T) {
	const timeout = 20 * time.Millisecond
	cb := New(2, timeout, 2)
	fail := func() error { return errors.New("down") }
	succeed := func() error { return nil }
	expect := func(want State) {
		t.Helper()
		if got := cb.GetState(); got != want {
			t.Fatalf("state = %v, want %v", got, want)
		}
	}

	_ = cb.Execute(fail)
	_ = cb.Execute(succeed) // resets the count
	_ = cb.Execute(fail)
	expect(Closed)
	_ = cb.Execute(fail)
	expect(Open)

	called := false
	if err := cb.Execute(func() error { called = true; return nil }); !errors.Is(err, ErrOpen) || called {
		t.Fatalf("open breaker let a call through (err %v)", err)
	}

	time.Sleep(timeout)
	_ = cb.Execute(fail)
	expect(Open) // a failed trial opens it again at once

	time.Sleep(timeout)
	_ = cb.Execute(succeed)
	expect(HalfOpen)
	_ = cb.Execute(succeed)
	expect(Closed)
}
