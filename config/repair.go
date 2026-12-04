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

var saveConfigToDir = func(cfg *Config, dir string) ([]byte, error) {
	return cfg.saveToDir(dir)
}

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
	td, data, exists, err := openExistingConfig(dir)
	if td != nil {
		_ = td.Close()
	}
	if err != nil || !exists {
		return "", err
	}
	return hashBytes(data), nil
}

func SaveWithBackup(dir string, cfg *Config, expectHash string, now time.Time) (backupPath, newHash string, err error) {
	if cfg == nil {
		return "", "", errors.New("configuration is required")
	}
	td, raw, exists, err := openExistingConfig(dir)
	if err != nil {
		return "", "", err
	}
	defer func() {
		if td != nil {
			_ = td.Close()
		}
	}()
	gotHash := ""
	if exists {
		gotHash = hashBytes(raw)
	}
	if gotHash != expectHash {
		return "", "", ErrConfigChanged
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return "", "", err
	}
	if exists {
		if ownershipChecks && td.info.Mode().Perm() != 0o700 {
			if err := td.chmod(0o700); err != nil {
				return "", "", fmt.Errorf("secure config directory %s: %w", td.path, err)
			}
		}
		backupName, err := writeBackupExclusive(td, FileName+".bak-"+now.UTC().Format("20060102-150405"), raw)
		if err != nil {
			return "", "", err
		}
		backupPath = filepath.Join(td.path, backupName)
	}
	if td != nil {
		_ = td.Close()
		td = nil
	}
	data, err := saveConfigToDir(cfg, dir)
	if err != nil {
		return backupPath, "", err
	}
	return backupPath, hashBytes(data), nil
}

func openExistingConfig(dir string) (td *trustedDir, data []byte, exists bool, err error) {
	td, err = openConfigDir(dir)
	if err != nil {
		if errors.Is(err, ErrNoConfig) {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	if err := checkOwner("config directory", td.path, td.info); err != nil {
		_ = td.Close()
		return nil, nil, false, err
	}
	f, fi, err := openConfigFile(td)
	if err != nil {
		if errors.Is(err, ErrNoConfig) {
			return td, nil, false, nil
		}
		_ = td.Close()
		return nil, nil, false, err
	}
	defer f.Close()
	path := filepath.Join(td.path, FileName)
	if !fi.Mode().IsRegular() {
		_ = td.Close()
		return nil, nil, false, fmt.Errorf("config file %s is not a regular file", path)
	}
	if err := checkOwner("config file", path, fi); err != nil {
		_ = td.Close()
		return nil, nil, false, err
	}
	data, err = readCapped(f.File, maxConfigFileBytes, path)
	if err != nil {
		_ = td.Close()
		return nil, nil, false, err
	}
	return td, data, true, nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

const maxBackupSuffix = 99

func writeBackupExclusive(td *trustedDir, base string, data []byte) (string, error) {
	name := base
	f, err := td.createIn(name)
	for i := 1; errors.Is(err, os.ErrExist) && i <= maxBackupSuffix; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
		f, err = td.createIn(name)
	}
	path := filepath.Join(td.path, name)
	if err != nil {
		return "", fmt.Errorf("create config backup %s: %w", path, err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = td.removeIn(name)
		return "", fmt.Errorf("write config backup %s: %w", path, err)
	}
	return name, nil
}
