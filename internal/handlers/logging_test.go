package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
)

func TestSaturatedLogQueuesDoNotBlockProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	r, router := testTransportRouter(t, []models.Path{{Location: "/", Target: upstream.URL}})
	// No logger is consuming these queues.
	r.accessLog = make(chan logging.AccessLogEntry, 1)
	r.eventLog = make(chan logging.EventLogMessage, 1)
	r.LogEvent(logging.EventLogMessage{Message: "first"})
	done := make(chan int, 1)
	go func() {
		r.LogEvent(logging.EventLogMessage{Message: "second"})
		_ = requestProxy(router, "/")
		done <- requestProxy(router, "/").Code
	}()
	select {
	case status := <-done:
		if status != http.StatusNoContent {
			t.Fatalf("proxy status %d", status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("log queue blocked request")
	}
	if access, event := r.LogDrops(); access != 1 || event != 1 {
		t.Fatalf("drops: access=%d event=%d", access, event)
	}
}

func TestCloseLogsDrainsAndRejectsConcurrentEnqueues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	r := &Routy{}
	r.startLogging()
	r.LogEvent(logging.EventLogMessage{Message: "before shutdown"})
	var producers sync.WaitGroup
	producers.Add(1)
	go func() {
		defer producers.Done()
		for i := 0; i < 512; i++ {
			r.LogEvent(logging.EventLogMessage{Message: "concurrent"})
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.CloseLogs(ctx); err != nil {
		t.Fatal(err)
	}
	producers.Wait()
	r.LogEvent(logging.EventLogMessage{Message: "after shutdown"})
	if err := r.CloseLogs(ctx); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "events.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "before shutdown") || strings.Contains(string(data), "after shutdown") {
		t.Fatalf("unexpected drain output")
	}
}

func TestCloseLogsReportsFailedSink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	if err := os.Mkdir(filepath.Join(dir, "events.log"), 0700); err != nil {
		t.Fatal(err)
	}
	r := &Routy{}
	r.startLogging()
	r.LogEvent(logging.EventLogMessage{Message: "unwritable"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.CloseLogs(ctx); err == nil {
		t.Fatal("expected sink failure")
	}
}

func TestLoggerSupervisorRetries(t *testing.T) {
	attempts := 0
	stop := make(chan struct{})
	err := superviseLogger("test", stop, func() error {
		attempts++
		if attempts == 1 {
			return os.ErrPermission
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}
