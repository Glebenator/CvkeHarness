//go:build recoveryfault

// Injects environment-triggered process exit faults at named recovery stages under recoveryfault.

package recovery

import (
	"os"
	"strconv"
)

func buildFaultHook() func(string, int) error {
	return func(stage string, index int) error {
		if os.Getenv("CVKE_RECOVERY_FAULT") == stage && (os.Getenv("CVKE_RECOVERY_FAULT_INDEX") == "" || os.Getenv("CVKE_RECOVERY_FAULT_INDEX") == strconv.Itoa(index)) {
			os.Exit(86)
		}
		return nil
	}
}
