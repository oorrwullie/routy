package logging

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	write := func(start, end int) {
		t.Helper()
		ch := make(chan string, end-start)
		for i := start; i < end; i++ {
			ch <- fmt.Sprintf("event-%02d", i)
		}
		close(ch)
		if err := writeRecordsWithLimit("events.log", ch, 22); err != nil {
			t.Fatal(err)
		}
	}
	write(0, 6)
	write(6, 10)
	// Two 11-byte records per file, last four files survive.
	for i := 0; i <= logBackups; i++ {
		name := "events.log"
		if i != 0 {
			name += fmt.Sprintf(".%d", i)
		}
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != 22 || info.Mode().Perm() != 0600 {
			t.Fatalf("%s: size=%d permissions=%o", name, info.Size(), info.Mode().Perm())
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: expected two records", name)
		}
		for j, line := range lines {
			var entry string
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf("event-%02d", 8-2*i+j); entry != want {
				t.Fatalf("%s: got %q want %q", name, entry, want)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "events.log.4")); !os.IsNotExist(err) {
		t.Fatalf("unexpected fourth backup: %v", err)
	}
}

func TestLogRotationRejectsNonregularBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	active := filepath.Join(dir, "events.log")
	if err := os.WriteFile(active, []byte("\"event-00\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "events.log.1"), 0700); err != nil {
		t.Fatal(err)
	}
	ch := make(chan string, 1)
	ch <- "event-01"
	close(ch)
	if err := writeRecordsWithLimit("events.log", ch, 11); err == nil {
		t.Fatal("expected nonregular backup error")
	}
	data, err := os.ReadFile(active)
	if err != nil || string(data) != "\"event-00\"\n" {
		t.Fatalf("existing log changed: %q, %v", data, err)
	}
}

func TestLogDestinationRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	target := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "events.log")); err != nil {
		t.Fatal(err)
	}
	ch := make(chan string, 1)
	ch <- "event-00"
	close(ch)
	if err := writeRecordsWithLimit("events.log", ch, 22); err == nil {
		t.Fatal("expected symlink rejection")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "untouched" {
		t.Fatalf("unrelated file changed: %q, %v", data, err)
	}
}

func TestOversizedExistingLogIsPreserved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	active := filepath.Join(dir, "events.log")
	legacy := strings.Repeat("\"event-00\"\n", 3)
	if err := os.WriteFile(active, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan string, 1)
	ch <- "event-01"
	close(ch)
	if err := writeRecordsWithLimit("events.log", ch, 22); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(active + ".1")
	if err != nil || string(data) != legacy {
		t.Fatalf("old log not preserved: %q, %v", data, err)
	}
	data, err = os.ReadFile(active)
	if err != nil || string(data) != "\"event-01\"\n" {
		t.Fatalf("new log incorrect: %q, %v", data, err)
	}
}

func TestExistingBackupPermissions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	backup := filepath.Join(dir, "events.log.1")
	if err := os.WriteFile(backup, []byte("legacy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backup, 0644); err != nil {
		t.Fatal(err)
	}
	ch := make(chan string)
	close(ch)
	if err := writeRecordsWithLimit("events.log", ch, 22); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(backup)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions: %o", info.Mode().Perm())
	}
}
