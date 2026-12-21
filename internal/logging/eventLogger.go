package logging

import "time"

type EventLogMessage struct {
	Timestamp string `json:"Timestamp"`
	Level     string `json:"Level"`
	Caller    string `json:"Caller"`
	Message   string `json:"Message"`
}

func (e EventLogMessage) Snapshot() EventLogMessage {
	e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	e.Level = boundedString(e.Level, 32)
	e.Caller = boundedString(e.Caller, 256)
	e.Message = boundedString(e.Message, 2048)
	return e
}

func StartEventLogger(logChan <-chan EventLogMessage) error {
	return writeRecords("events.log", logChan)
}
