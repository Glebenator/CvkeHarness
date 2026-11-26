package recovery

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

// platformMachineID reads the hardware UUID through ioreg, run with run's
// private temporary directory.
func platformMachineID(run fixedCommand) ([]byte, error) {
	run.tier, run.timeout, run.stdoutCap = proc.TierA, 10*time.Second, 1<<20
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
