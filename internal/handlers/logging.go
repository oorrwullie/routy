package handlers

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oorrwullie/routy/internal/logging"
)

const logQueueCapacity = 256

type logLifecycle struct {
	mu          sync.RWMutex
	stopped     bool
	stop        chan struct{}
	done        chan struct{}
	accessDrops atomic.Uint64
	eventDrops  atomic.Uint64
	drainFailed atomic.Bool
}

func (r *Routy) startLogging() {
	r.accessLog = make(chan logging.AccessLogEntry, logQueueCapacity)
	r.eventLog = make(chan logging.EventLogMessage, logQueueCapacity)
	r.logState.stop = make(chan struct{})
	r.logState.done = make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		if err := superviseLogger("access", r.logState.stop, func() error { return logging.StartAccessLogger(r.accessLog) }); err != nil {
			r.logState.drainFailed.Store(true)
		}
	}()
	go func() {
		defer workers.Done()
		if err := superviseLogger("event", r.logState.stop, func() error { return logging.StartEventLogger(r.eventLog) }); err != nil {
			r.logState.drainFailed.Store(true)
		}
	}()
	go func() {
		workers.Wait()
		close(r.logState.done)
	}()
}

func superviseLogger(name string, stop <-chan struct{}, run func() error) error {
	for {
		err := run()
		if err == nil {
			return nil
		}
		logging.ReportDiagnostic("%s log sink failed (records may be lost): %v", name, err)
		select {
		case <-stop:
			return err
		case <-time.After(time.Second):
		}
	}
}

// LogEvent never blocks on a slow or unavailable log sink.
func (r *Routy) LogEvent(event logging.EventLogMessage) {
	r.logState.mu.RLock()
	defer r.logState.mu.RUnlock()
	if !r.logState.stopped {
		select {
		case r.eventLog <- event.Snapshot():
			return
		default:
		}
	}
	r.logState.eventDrops.Add(1)
}

func (r *Routy) logAccess(req *http.Request) {
	r.logState.mu.RLock()
	defer r.logState.mu.RUnlock()
	if !r.logState.stopped {
		select {
		case r.accessLog <- logging.NewAccessLogEntry(req):
			return
		default:
		}
	}
	r.logState.accessDrops.Add(1)
}

// LogDrops counts enqueue rejections, not records lost due to IO errors.
func (r *Routy) LogDrops() (access, event uint64) {
	return r.logState.accessDrops.Load(), r.logState.eventDrops.Load()
}

// CloseLogs stops admissions, drains queued records and flushes the sinks.
// The deadline bounds waiting even if the filesystem is stalled.
func (r *Routy) CloseLogs(ctx context.Context) error {
	r.logState.mu.Lock()
	if !r.logState.stopped {
		r.logState.stopped = true
		close(r.logState.stop)
		close(r.accessLog)
		close(r.eventLog)
	}
	r.logState.mu.Unlock()
	select {
	case <-r.logState.done:
		if r.logState.drainFailed.Load() {
			return errors.New("log sink failure prevented complete drain")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
