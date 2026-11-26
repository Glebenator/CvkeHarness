package recovery

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

func platformMachineID() ([]byte, error) {
	run := fixedCommand{tier: proc.TierA, timeout: 10 * time.Second, stdoutCap: 1 << 20}
	b, err := run.run(context.Background(), "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return nil, fmt.Errorf("read local machine identity: %w", err)
	}
	m := regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([A-Fa-f0-9-]+)"`).FindSubmatch(b)
	if len(m) != 2 {
		return nil, fmt.Errorf("cannot establish local machine identity")
	}
	return m[1], nil
}
