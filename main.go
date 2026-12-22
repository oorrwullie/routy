package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oorrwullie/routy/internal/handlers"
	"github.com/oorrwullie/routy/internal/logging"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := handlers.NewRouty()
	if err != nil {
		log.Printf("Error creating new Routy: %s", err)
		return 1
	}
	defer closeLogs(r)
	r.LogEvent(logging.EventLogMessage{
		Level: "INFO", Caller: "Main()", Message: "Application is starting...",
	})
	if err := r.RouteContext(ctx); err != nil {
		r.LogEvent(logging.EventLogMessage{
			Level: "ERROR", Caller: "main()->r.RouteContext()", Message: err.Error(),
		})
		logging.ReportDiagnostic("routing failed: %v", err)
		return 1
	}
	return 0
}

func closeLogs(r *handlers.Routy) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := r.CloseLogs(ctx); err != nil {
		logging.ReportDiagnostic("log drain incomplete: %v", err)
	}
	if access, event := r.LogDrops(); access != 0 || event != 0 {
		logging.ReportDiagnostic("log enqueue drops: access=%d event=%d", access, event)
	}
	logging.FlushDiagnostics(ctx)
}
