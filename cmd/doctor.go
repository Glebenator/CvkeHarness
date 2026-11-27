// Runs configuration and host readiness checks and formats the doctor report.

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type DoctorStatus = doctor.Status

const (
	DoctorOK      = doctor.StatusOK
	DoctorWarning = doctor.StatusWarning
	DoctorProblem = doctor.StatusProblem
)

type DoctorReport = doctor.Report

type HostPrivileges = doctor.HostPrivileges

type DoctorOptions = doctor.Options

func init() {
	rootCmd.AddCommand(newDoctorCmd())
}

func newDoctorCmd() *cobra.Command {
	var asJSON, noResolve bool
	var stateFix string

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run runtime security, sandbox, permission, and secret diagnostics",
		Long: `Inspect sandbox confinement, effective sandbox mode, privilege, container
socket and container TCP API exposure, config and state file permissions
(config.yaml, authority.key, state.db, audit.jsonl), the security policy hash,
configured secret_ref resolution, and trusted PATH binaries.

Resolving secret_refs runs the configured exec:// and keychain:// helpers;
pass --no-resolve to skip resolution. Secret values and their lengths are
never printed.

Exits 0 when no problems are found (even with warnings), or 1 when any problem
is detected.

When state.db was created by an earlier CvkeHarness version, doctor offers on a
terminal to rename it to a timestamped backup or delete it, so v2 can create a
fresh one. Use --old-state backup|delete to choose without a prompt.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report := RunDoctor(cmd.Context(), DoctorOptions{NoResolve: noResolve})
			if asJSON {
				data, err := FormatDoctorJSON(report)
				if err != nil {
					return err
				}
				if _, err := cmd.OutOrStdout().Write(data); err != nil {
					return err
				}
			} else {
				useColor := shouldUseDoctorColor(cmd.OutOrStdout())
				if _, err := fmt.Fprint(cmd.OutOrStdout(), FormatDoctorText(report, useColor)); err != nil {
					return err
				}
			}
			if !asJSON && hasForeignStateDB(report) {
				fixed, err := offerForeignStateFix(cmd, stateFix)
				if err != nil {
					return err
				}
				if fixed {
					report = RunDoctor(cmd.Context(), DoctorOptions{NoResolve: noResolve})
				}
			}
			if report.Summary.Problems > 0 {
				return fmt.Errorf("doctor found %d problem(s)", report.Summary.Problems)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured diagnostics as JSON")
	cmd.Flags().StringVar(&stateFix, "old-state", "", "what to do with a pre-v2 state.db without asking: backup or delete")
	cmd.Flags().BoolVar(&noResolve, "no-resolve", false, "do not resolve secret_refs (runs no exec:// or keychain:// helpers)")
	return cmd
}

func RunDoctor(ctx context.Context, opts DoctorOptions) DoctorReport {
	return doctor.Run(ctx, opts)
}

func FormatDoctorJSON(report DoctorReport) ([]byte, error) {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func FormatDoctorText(report DoctorReport, useColor bool) string {
	var b strings.Builder
	b.WriteString("CvkeHarness Doctor (")
	b.WriteString(termui.SanitizeLine(report.Platform))
	b.WriteString(")\n")
	for _, note := range report.Notes {
		b.WriteString("Note: ")
		b.WriteString(termui.SanitizeLine(note))
		b.WriteByte('\n')
	}

	nameWidth := 0
	for _, c := range report.Checks {
		n := len(termui.SanitizeLine(c.Name))
		if n > nameWidth {
			nameWidth = n
		}
	}
	if nameWidth < 18 {
		nameWidth = 18
	}
	if nameWidth > 32 {
		nameWidth = 32
	}

	currentGroup := ""
	nextIndent := strings.Repeat(" ", 2+7+nameWidth+2)
	for _, c := range report.Checks {
		grp := termui.SanitizeLine(c.Group)
		if grp != currentGroup {
			b.WriteByte('\n')
			if useColor {
				b.WriteString("\x1b[1m")
				b.WriteString(grp)
				b.WriteString("\x1b[0m\n")
			} else {
				b.WriteString(grp)
				b.WriteByte('\n')
			}
			currentGroup = grp
		}

		name := termui.SanitizeLine(c.Name)
		msg := termui.SanitizeLine(c.Message)
		next := termui.SanitizeLine(c.NextStep)

		b.WriteString("  ")
		b.WriteString(formatDoctorBadge(c.Status, useColor))
		b.WriteByte(' ')
		b.WriteString(name)
		if pad := nameWidth - len(name); pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
		b.WriteString("  ")
		b.WriteString(msg)
		b.WriteByte('\n')

		if c.Status != DoctorOK && next != "" {
			b.WriteString(nextIndent)
			b.WriteString("Next: ")
			b.WriteString(next)
			b.WriteByte('\n')
		}
	}

	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf("Summary: %d ok, %d %s, %d %s\n",
		report.Summary.OK,
		report.Summary.Warnings, pluralize(report.Summary.Warnings, "warning", "warnings"),
		report.Summary.Problems, pluralize(report.Summary.Problems, "problem", "problems"),
	))
	return b.String()
}

func formatDoctorBadge(status DoctorStatus, useColor bool) string {
	var raw, code string
	switch status {
	case DoctorOK:
		raw, code = "[OK]  ", "\x1b[32m"
	case DoctorWarning:
		raw, code = "[WARN]", "\x1b[33m"
	case DoctorProblem:
		raw, code = "[FAIL]", "\x1b[31m"
	default:
		raw, code = "[????]", "\x1b[31m"
	}
	if !useColor {
		return raw
	}
	return code + raw + "\x1b[0m"
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func shouldUseDoctorColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}
