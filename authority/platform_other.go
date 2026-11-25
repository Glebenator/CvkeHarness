//go:build !linux

package authority

import (
	"context"
	"os"
)

// HardenProcess is a no-op on platforms other than Linux.
func HardenProcess() error { return nil }

func writeJournal(context.Context, string, AuditEvent) error { return os.ErrNotExist }
