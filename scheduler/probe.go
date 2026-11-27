package scheduler

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

const (
	MaxProbeTimeout      = time.Minute
	MaxProbePatternBytes = 512
	MaxProbeOutputBytes  = 8 << 10
)

// ProbeSpec is the exact operator-pinned process and health check.
type ProbeSpec struct {
	Argv          []string      `json:"argv"`
	Timeout       time.Duration `json:"timeout_ns"`
	ExitCode      int           `json:"exit_code"`
	StdoutPattern string        `json:"stdout_pattern,omitempty"`
	Limits        BreakerLimits `json:"limits"`
	// Network is "" (no sockets) or ProbeNetworkLoopback. It is part of the
	// pinned spec, so changing it needs a repin.
	Network string `json:"network,omitempty"`
}

// ProbeNetworkLoopback lets the probe connect to this machine only.
const ProbeNetworkLoopback = "loopback"

func (p ProbeSpec) Validate() error {
	if len(p.Argv) == 0 || len(p.Argv) > 64 || !filepath.IsAbs(p.Argv[0]) || filepath.Clean(p.Argv[0]) != p.Argv[0] {
		return errors.New("probe requires a clean absolute executable path and at most 64 argv entries")
	}
	for _, a := range p.Argv {
		if len(a) > 4096 || strings.ContainsRune(a, 0) || secrets.Mask(a) != a {
			return errors.New("probe arguments must be at most 4096 bytes and contain no NUL or secrets")
		}
	}
	if p.Timeout <= 0 || p.Timeout > MaxProbeTimeout {
		return fmt.Errorf("probe timeout must be positive and at most %s", MaxProbeTimeout)
	}
	if p.ExitCode < 0 || p.ExitCode > 255 {
		return errors.New("probe exit code must be between 0 and 255")
	}
	if len(p.StdoutPattern) > MaxProbePatternBytes || secrets.Mask(p.StdoutPattern) != p.StdoutPattern {
		return fmt.Errorf("probe stdout pattern must be at most %d bytes and contain no secrets", MaxProbePatternBytes)
	}
	if _, err := regexp.Compile(p.StdoutPattern); err != nil {
		return fmt.Errorf("invalid probe stdout pattern: %w", err)
	}
	if p.Limits.RunsPerHour < 0 || p.Limits.TokensPerHour < 0 {
		return errors.New("probe limits must be positive when set")
	}
	if p.Network != "" && p.Network != ProbeNetworkLoopback {
		return errors.New(`probe network must be "none" or "loopback"`)
	}
	return nil
}

func encodeProbe(p *ProbeSpec) (*string, error) {
	if p == nil {
		return nil, nil
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	spec := string(raw)
	return &spec, nil
}

func decodeProbe(spec *string) (*ProbeSpec, error) {
	if spec == nil {
		return nil, nil
	}
	// A JSON string can expand to six bytes per input byte.
	if len(*spec) > 64*4096*6+4096 {
		return nil, errors.New("stored probe specification exceeds the size limit")
	}
	var p ProbeSpec
	if err := json.Unmarshal([]byte(*spec), &p); err != nil {
		return nil, errors.New("invalid stored probe specification")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

type ProbeHealth string

const (
	ProbeHealthy         ProbeHealth = "healthy"
	ProbeStartFailed     ProbeHealth = "start_failed"
	ProbeTimedOut        ProbeHealth = "timed_out"
	ProbeExitMismatch    ProbeHealth = "exit_code_mismatch"
	ProbeRegexMismatch   ProbeHealth = "stdout_regex_mismatch"
	ProbeOutputTruncated ProbeHealth = "stdout_truncated"
)

func (h ProbeHealth) Summary() string {
	switch h {
	case ProbeHealthy:
		return "probe healthy"
	case ProbeStartFailed:
		return "probe could not start or complete safely"
	case ProbeTimedOut:
		return "probe timed out"
	case ProbeExitMismatch:
		return "probe exit code differed from the expected code"
	case ProbeRegexMismatch:
		return "probe stdout did not match the expected pattern"
	case ProbeOutputTruncated:
		return "probe stdout exceeded the match buffer"
	default:
		return "probe result unavailable"
	}
}

// ProbeResult records health and timing. Child output is never persisted here.
type ProbeResult struct {
	Health   ProbeHealth `json:"health"`
	At       time.Time   `json:"at"`
	ExitCode *int        `json:"exit_code,omitempty"`
}
