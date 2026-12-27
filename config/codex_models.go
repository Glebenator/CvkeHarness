// Reads the model list that the Codex CLI caches next to its login.

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

const (
	codexModelsFile     = "models_cache.json"
	codexModelsWhat     = "Codex CLI model list"
	codexModelListed    = "list"
	maxCodexModelsBytes = 8 << 20
	maxCodexModelID     = 128
)

func CodexCachedModels(authPath string) ([]string, error) {
	path := filepath.Join(filepath.Dir(authPath), codexModelsFile)
	f, td, err := openTrustedFile(path, codexModelsWhat)
	if err != nil {
		return nil, err
	}
	defer td.Close()
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", codexModelsWhat, path, err)
	}
	if err := checkHelperFile(path, fi); err != nil {
		return nil, fmt.Errorf("%s: %w", codexModelsWhat, err)
	}
	data, err := readCapped(f.File, maxCodexModelsBytes, codexModelsWhat+" "+path)
	if err != nil {
		return nil, err
	}
	var cache struct {
		Models []struct {
			Slug       string `json:"slug"`
			Visibility string `json:"visibility"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, fmt.Errorf("%s %s is not valid", codexModelsWhat, path)
	}
	var ids []string
	for _, m := range cache.Models {
		id := strings.TrimSpace(m.Slug)
		if m.Visibility != codexModelListed || id == "" || len(id) > maxCodexModelID || slices.Contains(ids, id) ||
			strings.ContainsFunc(id, func(r rune) bool { return !unicode.IsGraphic(r) || unicode.IsSpace(r) }) || secrets.Mask(id) != id {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New(codexModelsWhat + " has no models to choose from")
	}
	return ids, nil
}
