package search

import (
	"context"
	"time"
)

// SetInitialize replaces the readiness probe, so a test can make a server
// answer at a chosen moment.
func (s *Supervisor) SetInitialize(f func(ctx context.Context, c *HTTPClient, timeout time.Duration) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initialize = f
}

// WaitChild waits up to timeout for the current child to exit.
func (s *Supervisor) WaitChild(timeout time.Duration) {
	s.mu.Lock()
	proc := s.proc
	s.mu.Unlock()
	if proc == nil {
		return
	}
	select {
	case <-proc.done:
	case <-time.After(timeout):
	}
}
