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
	r, err := handlers.NewRouty()
	if err != nil {
		log.Fatalf("Error creating new Routy: %s", err)
	}

	shutdownChan := make(chan os.Signal, 1)
	signal.Notify(shutdownChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-shutdownChan

		msg := "Received shutdown signal. Performing graceful shutdown..."
		r.LogEvent(logging.EventLogMessage{
			Level:   "INFO",
			Caller:  "shutdown()",
			Message: msg,
		})

		closeLogs(r)
		os.Exit(0)
	}()

	msg := "Application is running..."
	r.LogEvent(logging.EventLogMessage{
		Level:   "INFO",
		Caller:  "Main()",
		Message: msg,
	})

	defer closeLogs(r)
	err = r.Route()
	if err != nil {
		r.LogEvent(logging.EventLogMessage{
			Level:   "ERROR",
			Caller:  "main()->r.Route()",
			Message: err.Error(),
		})
	}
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
