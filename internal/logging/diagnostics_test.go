package logging

import (
	"context"
	"testing"
	"time"
)

type stalledWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w stalledWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

func TestStalledDiagnosticsBounded(t *testing.T) {
	writer := stalledWriter{entered: make(chan struct{}, 1), release: make(chan struct{})}
	sink := newDiagnosticSink(writer)
	defer close(sink.queue)
	defer close(writer.release)
	sink.report("first")
	select {
	case <-writer.entered:
	case <-time.After(time.Second):
		t.Fatal("writer not entered")
	}
	for i := 0; i < 128; i++ {
		sink.report("overflow")
	}
	if len(sink.queue) != cap(sink.queue) {
		t.Fatal("expected saturated queue")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	sink.flush(ctx)
	if ctx.Err() == nil {
		t.Fatal("stalled diagnostics should reach deadline")
	}
}
