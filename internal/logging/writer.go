package logging

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/oorrwullie/routy/internal/models"
)

const (
	logMaxBytes int64 = 10 * 1024 * 1024
	logBackups        = 3
)

// rotatingLog has exactly one owner: the existing log writer goroutine.
// size includes buffered bytes, so rotation never splits a JSON record.
type rotatingLog struct {
	root   *os.Root
	name   string
	file   *os.File
	buffer *bufio.Writer
	size   int64
	max    int64
}

func (l *rotatingLog) regular(name string) (bool, error) {
	info, err := l.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("log destination %s is not a regular file", name)
	}
	return true, nil
}

func (l *rotatingLog) open() error {
	if _, err := l.regular(l.name); err != nil {
		return err
	}
	f, err := l.root.OpenFile(l.name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("log destination %s is not a regular file", l.name)
	}
	if err = f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	l.file = f
	l.buffer = bufio.NewWriterSize(f, 32*1024)
	l.size = info.Size()
	return nil
}

func (l *rotatingLog) flush() error {
	if l.buffer == nil {
		return nil
	}
	return l.buffer.Flush()
}

func (l *rotatingLog) close() error {
	if l.file == nil {
		return nil
	}
	err := errors.Join(l.flush(), l.file.Close())
	l.file = nil
	l.buffer = nil
	return err
}

func (l *rotatingLog) backup(index int) string {
	return l.name + "." + strconv.Itoa(index)
}

func (l *rotatingLog) rotate() error {
	// Refuse nonregular backup paths before changing any files. The
	// directory is operator-owned; the numbered names belong to Routy.
	for i := 1; i <= logBackups; i++ {
		if _, err := l.regular(l.backup(i)); err != nil {
			return err
		}
	}
	if err := l.close(); err != nil {
		return err
	}
	for i := logBackups; i >= 1; i-- {
		from := l.name
		if i > 1 {
			from = l.backup(i - 1)
		}
		exists, err := l.regular(from)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if err := l.root.Rename(from, l.backup(i)); err != nil {
			return err
		}
	}
	return l.open()
}

func (l *rotatingLog) write(record []byte) error {
	if int64(len(record)) > l.max {
		return fmt.Errorf("log record exceeds rotation limit")
	}
	if l.size > l.max-int64(len(record)) {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	n, err := l.buffer.Write(record)
	l.size += int64(n)
	return err
}

func writeRecords[T any](name string, records <-chan T) error {
	return writeRecordsWithLimit(name, records, logMaxBytes)
}

func writeRecordsWithLimit[T any](name string, records <-chan T, limit int64) (err error) {
	m, err := models.NewModel()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.DataDir, 0750); err != nil {
		return err
	}
	root, err := os.OpenRoot(m.DataDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	log := &rotatingLog{root: root, name: name, max: limit}
	// Tighten permissions on retained logs before accepting new records.
	for i := 1; i <= logBackups; i++ {
		name := log.backup(i)
		exists, err := log.regular(name)
		if err != nil {
			return err
		}
		if exists {
			if err := root.Chmod(name, 0600); err != nil {
				return err
			}
		}
	}
	if err := log.open(); err != nil {
		return err
	}
	defer func() {
		if closeErr := log.close(); err == nil {
			err = closeErr
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case record, ok := <-records:
			if !ok {
				return log.flush()
			}
			data, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if err := log.write(append(data, '\n')); err != nil {
				return err
			}
		case <-ticker.C:
			if err := log.flush(); err != nil {
				return err
			}
		}
	}
}
