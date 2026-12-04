// Loads broken configs for in-place repair and performs conflict-checked saves with backups.

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var ErrConfigChanged = errors.New("config.yaml changed on disk since this page loaded")

func LoadForRepair(dir string) (cfg *Config, problems []string, err error) {
	td, err := openConfigDir(dir)
	if err != nil {
		return nil, nil, err
	}
	defer td.Close()
	if err := checkPrivateDir("config directory", td.path, td.info); err != nil {
		return nil, nil, err
	}
	f, fi, err := openConfigFile(td)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	path := filepath.Join(td.path, FileName)
	if err := checkConfigFileInfo(path, fi); err != nil {
		return nil, nil, err
	}
	data, err := readCapped(f.File, maxConfigFileBytes, path)
	if err != nil {
		return nil, nil, err
	}
	doc, err := parseConfigDocument(data, path)
	if err != nil {
		return nil, nil, err
	}
	if err := checkTopLevelFields(doc, path); err != nil {
		return nil, nil, err
	}
	var parsed Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&parsed); err != nil {
		return nil, nil, formatDecodeError(path, err)
	}
	parsed.sourcePath = path
	parsed.Normalize()
	prefix := path + ": "
	if verr := parsed.Validate(); verr != nil {
		problems = append(problems, strings.TrimPrefix(verr.Error(), prefix))
	}
	if rerr := parsed.CheckReady(); rerr != nil {
		msg := strings.TrimPrefix(rerr.Error(), prefix)
		if !slices.Contains(problems, msg) {
			problems = append(problems, msg)
		}
	}
	return &parsed, problems, nil
}

func FileHash(dir string) (string, error) {
	data, _, exists, err := readExistingConfig(dir)
	if err != nil || !exists {
		return "", err
	}
	return hashBytes(data), nil
}

func SaveWithBackup(dir string, cfg *Config, expectHash string, now time.Time) (backupPath string, err error) {
	if cfg == nil {
		return "", errors.New("configuration is required")
	}
	raw, realDir, exists, err := readExistingConfig(dir)
	if err != nil {
		return "", err
	}
	gotHash := ""
	if exists {
		gotHash = hashBytes(raw)
	}
	if gotHash != expectHash {
		return "", ErrConfigChanged
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	if exists {
		backupPath = filepath.Join(realDir, FileName+".bak-"+now.UTC().Format("20060102-150405"))
		if err := writeBackupExclusive(backupPath, raw); err != nil {
			return "", err
		}
	}
	if err := cfg.SaveToDir(dir); err != nil {
		return "", err
	}
	return backupPath, nil
}

func readExistingConfig(dir string) (data []byte, realDir string, exists bool, err error) {
	td, err := openConfigDir(dir)
	if err != nil {
		if errors.Is(err, ErrNoConfig) {
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	defer td.Close()
	if err := checkOwner("config directory", td.path, td.info); err != nil {
		return nil, "", false, err
	}
	f, fi, err := openConfigFile(td)
	if err != nil {
		if errors.Is(err, ErrNoConfig) {
			return nil, td.path, false, nil
		}
		return nil, "", false, err
	}
	defer f.Close()
	path := filepath.Join(td.path, FileName)
	if !fi.Mode().IsRegular() {
		return nil, "", false, fmt.Errorf("config file %s is not a regular file", path)
	}
	if err := checkOwner("config file", path, fi); err != nil {
		return nil, "", false, err
	}
	data, err = readCapped(f.File, maxConfigFileBytes, path)
	if err != nil {
		return nil, "", false, err
	}
	return data, td.path, true, nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeBackupExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create config backup %s: %w", path, err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write config backup %s: %w", path, err)
	}
	return nil
}
