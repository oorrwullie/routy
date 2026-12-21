package logging

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
)

type diagnostic struct {
	message string
	flushed chan struct{}
}

type diagnosticSink struct {
	queue chan diagnostic
}

func newDiagnosticSink(out io.Writer) *diagnosticSink {
	sink := &diagnosticSink{queue: make(chan diagnostic, 32)}
	// Separate logger: a stalled stderr must not hold the global logger lock.
	logger := log.New(out, "", log.LstdFlags)
	go func() {
		for item := range sink.queue {
			if item.flushed != nil {
				close(item.flushed)
				continue
			}
			logger.Print(item.message)
		}
	}()
	return sink
}

var diagnostics = sync.OnceValue(func() *diagnosticSink { return newDiagnosticSink(os.Stderr) })

func (s *diagnosticSink) report(message string) {
	select {
	case s.queue <- diagnostic{message: boundedString(message, 2048)}:
	default:
	}
}

func (s *diagnosticSink) flush(ctx context.Context) {
	done := make(chan struct{})
	select {
	case s.queue <- diagnostic{flushed: done}:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ReportDiagnostic is best effort and never waits for stderr.
func ReportDiagnostic(format string, args ...any) {
	diagnostics().report(fmt.Sprintf(format, args...))
}

// FlushDiagnostics waits only within the caller's deadline for preceding reports.
func FlushDiagnostics(ctx context.Context) {
	diagnostics().flush(ctx)
}

// DiagnosticLogger adapts net/http diagnostics to the same bounded queue.
func DiagnosticLogger() *log.Logger {
	return log.New(diagnosticWriter{}, "", 0)
}

type diagnosticWriter struct{}

func (diagnosticWriter) Write(p []byte) (int, error) {
	ReportDiagnostic("%s", p[:min(len(p), 2048)])
	return len(p), nil
}
