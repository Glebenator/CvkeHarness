// Locates the Codex CLI login and reads it with the same checks as other secret files.

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/provider"
)

const ProviderCodex = "codex"

const codexHomeEnv = "CODEX_HOME"

func CodexAuthPath(lookupEnv func(string) (string, bool), home string) (string, error) {
	if v, ok := lookupEnv(codexHomeEnv); ok && strings.TrimSpace(v) != "" {
		v = strings.TrimSpace(v)
		if !filepath.IsAbs(v) {
			return "", fmt.Errorf("CODEX_HOME is set to a relative path; set it to the absolute path of the Codex CLI home or unset it to use ~/.codex")
		}
		path := filepath.Join(filepath.Clean(v), "auth.json")
		if !secrets.IsCredentialTarget(path) {
			return "", fmt.Errorf("CODEX_HOME %s is not a directory CvkeHarness keeps away from tools; unset CODEX_HOME to use ~/.codex, or keep the Codex CLI home in a directory named .codex", filepath.Clean(v))
		}
		return path, nil
	}
	if home == "" || !filepath.IsAbs(home) {
		return "", errors.New("cannot find your home directory to locate the Codex CLI login; set CODEX_HOME to the absolute path of a directory named .codex")
	}
	return filepath.Join(filepath.Clean(home), ".codex", "auth.json"), nil
}

func LoadCodexLogin(path string) (provider.CodexAuth, error) {
	if runtime.GOOS == "windows" {
		return provider.CodexAuth{}, &provider.CodexLoginError{Message: "The Codex CLI login cannot be used on Windows because CvkeHarness cannot verify who may read the file; use an openai connection with an env:// API key instead."}
	}
	f, td, err := openTrustedFile(path, "Codex CLI login")
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return provider.CodexAuth{}, &provider.CodexLoginError{Reason: provider.ErrCodexNotSignedIn, Message: fmt.Sprintf("No Codex CLI login found at %s; run `%s`, choose Sign in with ChatGPT, and try again.", path, provider.CodexLoginCommand)}
		case errors.Is(err, safefs.ErrSymlink):
			return provider.CodexAuth{}, &provider.CodexLoginError{Message: fmt.Sprintf("The Codex CLI login at %s is reached through a symlink; replace the link with the real file (or run `%s` to recreate it) and try again.", path, provider.CodexLoginCommand)}
		}
		return provider.CodexAuth{}, err
	}
	defer td.Close()
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return provider.CodexAuth{}, fmt.Errorf("Codex CLI login %s: %w", path, err)
	}
	if err := checkSecretFileInfo(path, fi, false); err != nil {
		return provider.CodexAuth{}, fmt.Errorf("Codex CLI login: %w", err)
	}
	data, err := readCapped(f.File, MaxSecretFileBytes, "Codex CLI login "+path)
	if err != nil {
		return provider.CodexAuth{}, err
	}
	return provider.ParseCodexAuth(path, data)
}

const codexExpirySoon = 24 * time.Hour

type CodexLoginState int

const (
	CodexUnreadable CodexLoginState = iota
	CodexNotSignedIn
	CodexSignedIn
	CodexExpired
	CodexAPIKeyMode
)

type CodexLoginStatus struct {
	Path        string
	State       CodexLoginState
	OK          bool
	Soon        bool
	SignInHelps bool
	Expires     time.Time
	Message     string
	NextStep    string
}

func CheckCodexLogin(lookupEnv func(string) (string, bool), home string, now time.Time) CodexLoginStatus {
	path, err := CodexAuthPath(lookupEnv, home)
	if err != nil {
		return CodexLoginStatus{Message: err.Error(), NextStep: "Unset CODEX_HOME or point it at the absolute path of a directory named .codex."}
	}
	next := fmt.Sprintf("Run `%s`, choose Sign in with ChatGPT, then rerun cvkeharness doctor.", provider.CodexLoginCommand)
	auth, err := LoadCodexLogin(path)
	if err != nil {
		st := CodexLoginStatus{Path: path, Message: err.Error(), NextStep: next, SignInHelps: errors.Is(err, provider.ErrCodexLogin) && runtime.GOOS != "windows"}
		switch {
		case errors.Is(err, provider.ErrCodexNotSignedIn):
			st.State = CodexNotSignedIn
		case errors.Is(err, provider.ErrCodexAPIKeyMode):
			st.State = CodexAPIKeyMode
		}
		return st
	}
	refresh := fmt.Sprintf("Run `%s` once so the Codex CLI refreshes its login (or `%s`).", provider.CodexRefreshCommand, provider.CodexLoginCommand)
	if auth.ExpiredAt(now) {
		return CodexLoginStatus{Path: path, State: CodexExpired, SignInHelps: true, Expires: auth.Expires, Message: provider.CodexExpiredError(path, auth.Expires).Error(), NextStep: refresh}
	}
	st := CodexLoginStatus{Path: path, State: CodexSignedIn, OK: true, SignInHelps: true, Expires: auth.Expires, Message: "ChatGPT login found at " + path}
	if auth.Expires.IsZero() {
		st.Message += "; the access token does not state when it expires"
		return st
	}
	left := auth.Expires.Sub(now).Round(time.Minute)
	st.Message += fmt.Sprintf("; access token expires %s (in %s)", auth.Expires.UTC().Format("2006-01-02 15:04 UTC"), left)
	if left < codexExpirySoon {
		st.Soon, st.NextStep = true, refresh
	}
	return st
}
