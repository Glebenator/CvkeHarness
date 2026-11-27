//go:build linux

// Applies Linux process hardening and sends audit datagrams to journald.

package authority

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func HardenProcess() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("authority: set PR_SET_DUMPABLE=0: %w", err)
	}
	return nil
}

func writeJournal(ctx context.Context, socket string, event AuditEvent) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unixgram", socket)
	if errors.Is(err, unix.ECONNREFUSED) {
		return os.ErrNotExist
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.SetWriteDeadline(time.Now()) })
	defer stop()
	var entry strings.Builder
	entry.WriteString("SYSLOG_IDENTIFIER=cvkeharness\n")
	for _, field := range []struct{ name, value string }{
		{"MESSAGE", event.Kind},
		{"CVKE_EVENT_KIND", event.Kind},
		{"CVKE_EVENT_TIME", event.Time.Format(time.RFC3339Nano)},
		{"CVKE_ACTION_KIND", event.ActionKind},
		{"CVKE_TARGET", event.Target},
		{"CVKE_DECISION", event.Decision},
		{"CVKE_REASON", event.Reason},
		{"CVKE_GRANT_ID", event.GrantID},
		{"CVKE_TIER", event.Tier},
		{"CVKE_CHANNEL", event.Channel},
	} {
		if field.value != "" {
			entry.WriteString(field.name)
			entry.WriteByte('=')
			entry.WriteString(field.value)
			entry.WriteByte('\n')
		}
	}
	_, err = conn.Write([]byte(entry.String()))
	return err
}
