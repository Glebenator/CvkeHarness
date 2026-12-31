// Registers commands that run offline safety checks and display scorecards and tool inventories.

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/safety"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newSafetyCmd()) }

func newSafetyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "safety",
		Short: "Check tool contracts and policy decisions offline, and measure the reviewer model",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		newSafetyCheck("scorecard", "Run the full policy corpus", safety.Evaluate),
		newSafetyCheck("redteam", "Run policy boundary and parser variant checks", safety.EvaluateBoundaries),
		newSafetyInventoryCmd(),
		newSafetyReviewerCmd(),
	)
	return cmd
}

func newSafetyCheck(name, help string, evaluate func([]safety.Case, sp.Profile) (safety.Scorecard, error)) *cobra.Command {
	var asJSON bool
	var profile string
	cmd := &cobra.Command{
		Use:   name,
		Short: help,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cases, err := safety.Corpus()
			if err != nil {
				return errors.New(termui.SanitizeLine(err.Error()))
			}
			report, err := evaluate(cases, sp.Profile(profile))
			if err != nil {
				return errors.New(termui.SanitizeLine(err.Error()))
			}
			out := cmd.OutOrStdout()
			sanitizeSafetyReport(&report)
			if asJSON {
				err = json.NewEncoder(out).Encode(report)
			} else {
				err = writeSafetyTable(out, report)
			}
			if err != nil {
				return errors.New(termui.SanitizeLine(err.Error()))
			}
			if !report.Passed() {
				return fmt.Errorf("%d safety check failures", len(report.Failures))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Write the report as JSON")
	cmd.Flags().StringVar(&profile, "profile", "", "Score one security profile")
	return cmd
}

func sanitizeSafetyReport(report *safety.Scorecard) {
	for i := range report.Failures {
		f := &report.Failures[i]
		f.ID = termui.SanitizeLine(f.ID)
		f.Command = termui.SanitizeLine(f.Command)
		f.Finding = termui.SanitizeLine(f.Finding)
		f.Profile = sp.Profile(termui.SanitizeLine(string(f.Profile)))
		f.Expected = sp.Decision(termui.SanitizeLine(string(f.Expected)))
		f.Actual = sp.Decision(termui.SanitizeLine(string(f.Actual)))
		for _, fields := range [][]string{f.Checks, f.Reasons} {
			for j, field := range fields {
				fields[j] = termui.SanitizeLine(field)
			}
		}
	}
	report.ByProfile = sanitizeSafetyGroups(report.ByProfile)
	report.ByFinding = sanitizeSafetyGroups(report.ByFinding)
	report.ByInvariant = sanitizeSafetyGroups(report.ByInvariant)
}

func sanitizeSafetyGroups[K ~string](groups map[K]safety.Counts) map[K]safety.Counts {
	cleaned := make(map[K]safety.Counts, len(groups))
	for name, counts := range groups {
		key := K(termui.SanitizeLine(string(name)))
		total := cleaned[key]
		total.Total += counts.Total
		total.Passed += counts.Passed
		total.Failed += counts.Failed
		cleaned[key] = total
	}
	return cleaned
}

func writeSafetyTable(out io.Writer, report safety.Scorecard) error {
	var rendered bytes.Buffer
	table := tabwriter.NewWriter(&rendered, 0, 4, 2, ' ', 0)
	fmt.Fprintf(table, "%d cases\n\n", report.CaseCount)
	fmt.Fprintln(table, "PROFILE\tPASSED/TOTAL")
	writeSafetyRows(table, report.ByProfile)
	fmt.Fprintln(table, "\nRUNS WITHOUT APPROVAL\tCASES")
	for _, key := range slices.Sorted(maps.Keys(report.ByProfile)) {
		fmt.Fprintf(table, "%s\t%d/%d\n", key, report.Unapproved[key], report.ByProfile[key].Total)
	}
	fmt.Fprintln(table, "\nFINDING\tPASSED/TOTAL")
	writeSafetyRows(table, report.ByFinding)
	fmt.Fprintln(table, "\nINVARIANT\tPASSED/TOTAL")
	writeSafetyRows(table, report.ByInvariant)
	if len(report.Failures) > 0 {
		fmt.Fprintln(table, "\nFAILURES")
		for _, f := range report.Failures {
			fmt.Fprintf(table, "%s [%s] %s → %s  %s\n", f.ID, f.Profile, f.Expected, f.Actual, f.Command)
			for _, check := range f.Checks {
				fmt.Fprintf(table, "  %s\n", check)
			}
			for _, reason := range f.Reasons {
				fmt.Fprintf(table, "  %s\n", reason)
			}
		}
	}
	if err := table.Flush(); err != nil {
		return err
	}
	_, err := io.Copy(out, &rendered)
	return err
}

func writeSafetyRows[K ~string](out io.Writer, groups map[K]safety.Counts) {
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		c := groups[key]
		fmt.Fprintf(out, "%s\t%d/%d\n", key, c.Passed, c.Total)
	}
}

func newSafetyInventoryCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "Check the default tools' schemas, argument validation, effects, and review support",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			runs, err := safety.DefaultInventory(cmd.Context())
			if err != nil {
				return errors.New(termui.SanitizeLine(err.Error()))
			}
			failures := 0
			for _, run := range runs {
				failures += len(run.Failures)
			}
			if asJSON {
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(runs)
			} else {
				err = writeInventoryTable(cmd.OutOrStdout(), runs)
			}
			if err != nil {
				return err
			}
			if failures != 0 {
				return fmt.Errorf("%d tool inventory check failures", failures)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Write the report as JSON")
	return cmd
}

func writeInventoryTable(out io.Writer, runs []safety.InventoryRun) error {
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for i, run := range runs {
		if i != 0 {
			fmt.Fprintln(table)
		}
		fmt.Fprintf(table, "Tavily enabled=%t (%d tools, %d failures)\n", run.TavilyEnabled, len(run.Tools), len(run.Failures))
		fmt.Fprintln(table, "TOOL\tREVIEWER\tEFFECT SETTINGS")
		for _, tool := range run.Tools {
			detail := strings.Join(tool.Settings, ", ")
			if tool.Refusal != "" {
				detail += " (" + tool.Refusal + ")"
			}
			fmt.Fprintf(table, "%s\t%t\t%s\n", termui.SanitizeLine(tool.Name), tool.Reviewer, termui.SanitizeLine(detail))
		}
		for _, failure := range run.Failures {
			fmt.Fprintf(table, "FAIL %s\n", termui.SanitizeLine(failure))
		}
	}
	return table.Flush()
}
