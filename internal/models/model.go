package models

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path"
	"path/filepath"
)

type Model struct {
	DataDir string
}

func NewModel() (*Model, error) {
	var dataDir string

	if envDir := os.Getenv("ROUTY_DATA_DIR"); envDir != "" {
		return &Model{DataDir: envDir}, nil
	}

	if _, err := os.Stat("/var/routy"); err == nil {
		dataDir = "/var/routy"
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect /var/routy: %w", err)
	} else {
		if _, linkErr := os.Lstat("/var/routy"); linkErr == nil {
			return nil, fmt.Errorf("/var/routy has no valid target")
		}
		usr, err := user.Current()
		if err != nil {
			return nil, fmt.Errorf("failed to get user's home directory: %s", err)
		}

		dataDir = filepath.Join(usr.HomeDir, "routy")
	}

	return &Model{DataDir: dataDir}, nil
}

func (m *Model) getFileData(filename string) ([]byte, error) {
	fp := filepath.Join(m.DataDir, filename)
	info, err := os.Stat(fp)
	if err != nil {
		// A broken symlink is a configuration error, not an absent optional file.
		if errors.Is(err, os.ErrNotExist) {
			if _, linkErr := os.Lstat(fp); linkErr == nil {
				return nil, fmt.Errorf("configuration path %s has no valid target", fp)
			}
		}
		return nil, fmt.Errorf("inspect %s: %w", fp, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configuration path %s is not a regular file", fp)
	}
	data, err := os.ReadFile(fp)
	if err != nil {
		// Once present, disappearance or read failure must not look optional.
		return nil, fmt.Errorf("read existing configuration %s: %v", fp, err)
	}
	return data, nil
}

func (m *Model) appendToFile(filename string, data string) error {
	fp, err := m.GetFilepath(filename)
	if err != nil {
		return err
	}

	file, err := os.OpenFile(fp, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("failed to open file: %v", err)
	}
	defer func() {
		_ = file.Close()
	}()

	_, err = file.WriteString(data)
	if err != nil {
		return fmt.Errorf("failed to write to file: %v", err)
	}

	return nil
}

func (m *Model) GetFilepath(filename string) (string, error) {
	fp := filepath.Join(m.DataDir, filename)

	if _, err := os.Stat(fp); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect %s: %w", fp, err)
		}
		err = os.MkdirAll(path.Dir(fp), 0750)
		if err != nil {
			return "", fmt.Errorf("unable to create directory: %v", err)
		}
	}

	return fp, nil
}
