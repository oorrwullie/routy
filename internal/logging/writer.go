package logging

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/oorrwullie/routy/internal/models"
)

func writeRecords[T any](name string, records <-chan T) (err error) {
	m, err := models.NewModel()
	if err != nil {
		return err
	}
	path, err := m.GetFilepath(name)
	if err != nil {
		return err
	}
	if info, statErr := os.Stat(path); statErr == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("log destination %s is not a regular file", name)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	out := bufio.NewWriterSize(f, 32*1024)
	enc := json.NewEncoder(out)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case record, ok := <-records:
			if !ok {
				return out.Flush()
			}
			if err := enc.Encode(record); err != nil {
				return err
			}
		case <-ticker.C:
			if err := out.Flush(); err != nil {
				return err
			}
		}
	}
}
