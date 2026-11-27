package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/state"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newMemoryCommand(openMemory)) }

type memoryOpener func(context.Context) (*memory.Store, func(), error)

func openMemory(ctx context.Context) (*memory.Store, func(), error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, nil, err
	}
	// Record authentication is independent of the effective grant policy.
	// The operator can inspect memory even when config.yaml needs repair.
	policy, err := config.DefaultConfig().EffectiveSecurity()
	if err != nil {
		return nil, nil, err
	}
	db, err := state.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		return nil, nil, fmt.Errorf("open memory state: %w; run cvkeharness doctor", err)
	}
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
	if err == nil {
		var store *memory.Store
		store, err = memory.New(ctx, db, auth, memory.Options{})
		if err == nil {
			return store, func() { _ = db.Close() }, nil
		}
	}
	_ = db.Close()
	return nil, nil, fmt.Errorf("open operational memory: %w; run cvkeharness doctor", err)
}

func newMemoryCommand(open memoryOpener) *cobra.Command {
	root := &cobra.Command{Use: "memory", Short: "Manage target-scoped operational memory", Args: cobra.NoArgs}
	command := func(use, short string, args cobra.PositionalArgs,
		run func(*cobra.Command, *memory.Store, []string) error) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: args, RunE: func(c *cobra.Command, args []string) error {
			store, closeStore, err := open(c.Context())
			if err != nil {
				return errors.New(safeLine(err.Error()))
			}
			defer closeStore()
			if err := run(c, store, args); err != nil {
				return errors.New(safeLine(err.Error()))
			}
			return nil
		}}
	}

	var jsonTargets bool
	targets := command("targets", "List enrolled targets", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			rows, err := s.Targets(c.Context())
			if err != nil {
				return err
			}
			for n := range rows {
				rows[n].ID = safeLine(rows[n].ID)
				rows[n].Environment = safeLine(rows[n].Environment)
				rows[n].Label = safeLine(rows[n].Label)
			}
			out := c.OutOrStdout()
			if jsonTargets {
				return memoryJSON(out, rows)
			}
			tab := memoryTable(out)
			fmt.Fprintln(tab, "TARGET ID\tENVIRONMENT\tLABEL\tVERIFICATION")
			for _, t := range rows {
				verification := "valid"
				if !t.Usable || !t.Sealed {
					verification = "FAILED (see memory reseal " + t.ID + ")"
				}
				fmt.Fprintf(tab, "%s\t%s\t%q\t%s\n", t.ID, t.Environment, t.Label, verification)
			}
			return tab.Flush()
		})
	targets.Flags().BoolVar(&jsonTargets, "json", false, "Print JSON")
	var target memory.Target
	targetAdd := command("add", "Enroll a stable target ID and environment", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			if err := s.AddTarget(c.Context(), target); err != nil {
				return err
			}
			_, err := fmt.Fprintf(c.OutOrStdout(), "Enrolled %s (%s)\n", safeLine(target.ID), safeLine(target.Environment))
			return err
		})
	targetAdd.Flags().StringVar(&target.ID, "id", "", "Stable target ID")
	targetAdd.Flags().StringVar(&target.Environment, "environment", "", "Environment, such as prod, staging or dev")
	targetAdd.Flags().StringVar(&target.Label, "label", "", "Exact display label")
	memoryRequired(targetAdd, "id", "environment", "label")
	targets.AddCommand(targetAdd)
	root.AddCommand(targets)

	var listOpts memory.ListOptions
	var filterKind string
	var jsonList bool
	list := command("list", "List live items, or all items with --all", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			listOpts.Kind = memory.Kind(filterKind)
			list := memoryRows
			if listOpts.All {
				// --all also lists the rows of a target that fails its
				// integrity check, marked in the INTEGRITY column.
				issues, err := s.IntegrityIssues(c.Context())
				if err != nil {
					return err
				}
				for _, issue := range issues {
					fmt.Fprintln(c.ErrOrStderr(), "Warning:", safeLine(issue.Error()))
				}
				list = func(ctx context.Context, s *memory.Store, opts memory.ListOptions) ([]memory.Inspection, error) {
					rows, err := s.Export(ctx, opts)
					for n := range rows {
						rows[n] = displayMemoryItem(rows[n])
					}
					return rows, err
				}
			}
			rows, err := list(c.Context(), s, listOpts)
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			if jsonList {
				return memoryJSON(out, rows)
			}
			tab := memoryTable(out)
			fmt.Fprintln(tab, "ID\tTARGET\tENVIRONMENT\tKIND\tSTATUS\tTRUST\tINTEGRITY\tRECALL\tBODY")
			for _, i := range rows {
				integrity := "ok"
				if !i.MACValid || !i.TargetSealed {
					integrity = "FAILED"
				}
				recall := "excluded from recall"
				if i.Live {
					recall = "eligible for recall"
				}
				body := []rune(safeLine(i.Body))
				if len(body) > 100 {
					body = append(body[:100], '…')
				}
				fmt.Fprintf(tab, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%q\n",
					i.ID, i.TargetID, i.Environment, i.Kind, i.Status, i.Trust, integrity, recall, string(body))
			}
			return tab.Flush()
		})
	list.Flags().StringVar(&listOpts.TargetID, "target", "", "Filter by exact target ID")
	list.Flags().StringVar(&filterKind, "kind", "", "Filter by kind")
	list.Flags().BoolVar(&listOpts.All, "all", false, "Include expired, retired, candidate and invalid entries")
	list.Flags().BoolVar(&jsonList, "json", false, "Print JSON")

	var jsonInspect bool
	inspect := command("inspect <id>", "Show stored fields, integrity and retrieval eligibility", cobra.ExactArgs(1),
		func(c *cobra.Command, s *memory.Store, args []string) error {
			item, err := s.Inspect(c.Context(), args[0])
			if err != nil {
				return err
			}
			item = displayMemoryItem(item)
			if jsonInspect {
				return memoryJSON(c.OutOrStdout(), item)
			}
			_, err = io.WriteString(c.OutOrStdout(), memoryDetails(item))
			return err
		})
	inspect.Flags().BoolVar(&jsonInspect, "json", false, "Print JSON")

	transition := func(verb, short string, change func(*memory.Store, context.Context, string) (memory.Inspection, error)) *cobra.Command {
		return command(verb+" <id>", short, cobra.ExactArgs(1),
			func(c *cobra.Command, s *memory.Store, args []string) error {
				item, err := change(s, c.Context(), args[0])
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(c.OutOrStdout(), "%s is %s/%s\n", safeLine(item.ID), safeLine(string(item.Status)), safeLine(string(item.Trust)))
				return err
			})
	}

	var addTarget, addKind, addText string
	add := command("add", "Write an operator-verified entry for an enrolled target", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			targets, err := s.Targets(c.Context())
			if err != nil {
				return err
			}
			for _, t := range targets {
				if t.ID != addTarget || !t.Usable {
					continue
				}
				saved, err := s.Remember(c.Context(), memory.WriteRequest{
					Target: memory.TargetRef{ID: t.ID, Environment: t.Environment}, Kind: memory.Kind(addKind),
					Text: addText, Provenance: memory.Provenance{Source: memory.Operator},
				})
				if err != nil {
					return err
				}
				suffix := ""
				if saved.Masked {
					suffix = " (secret masking changed the submitted text)"
				}
				_, err = fmt.Fprintf(c.OutOrStdout(), "Saved %s%s\n", safeLine(saved.ID), suffix)
				return err
			}
			return errors.New("unknown or invalid target ID; run memory targets or memory targets add")
		})
	add.Flags().StringVar(&addTarget, "target", "", "Exact target ID")
	add.Flags().StringVar(&addKind, "kind", "", "fact, playbook, finding or caution")
	add.Flags().StringVar(&addText, "text", "", "Secret-free body")
	memoryRequired(add, "target", "kind", "text")

	var exportOpts memory.ListOptions
	var format string
	var jsonExport bool
	export := command("export", "Write a read-only export of all selected entries to stdout", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			if (format != "json" && format != "md") || (jsonExport && format == "md") {
				return errors.New("select one export format with --format json or --format md")
			}
			exportOpts.All = true
			rows, err := s.Export(c.Context(), exportOpts)
			for n := range rows {
				rows[n] = displayMemoryItem(rows[n])
			}
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			if format == "json" {
				return memoryJSON(out, rows)
			}
			if _, err := fmt.Fprintln(out, "# Operational memory"); err != nil {
				return err
			}
			for _, i := range rows {
				// Indent every field, so stored text cannot inject Markdown.
				body := strings.ReplaceAll(strings.TrimSuffix(memoryDetails(i), "\n"), "\n", "\n    ")
				if _, err := fmt.Fprintf(out, "\n    %s\n", body); err != nil {
					return err
				}
			}
			return nil
		})
	export.Flags().StringVar(&exportOpts.TargetID, "target", "", "Filter by exact target ID")
	export.Flags().StringVar(&format, "format", "json", "json or md")
	export.Flags().BoolVar(&jsonExport, "json", false, "Print JSON")

	reseal := command("reseal <target>", "Review and re-seal a target's current memory", cobra.ExactArgs(1),
		func(c *cobra.Command, s *memory.Store, args []string) error {
			if !isTerminal(c.InOrStdin()) {
				return usageError("open a terminal to confirm memory reseal")
			}
			target := safeLine(args[0])
			ok, err := s.Reseal(c.Context(), args[0], func(rows []memory.Inspection) (bool, error) {
				for n := range rows {
					rows[n] = displayMemoryItem(rows[n])
				}
				fmt.Fprintf(c.OutOrStdout(), "Review all remaining memory for %s. Invalid rows will be discarded. Check for missing or rolled-back entries before continuing.\n", target)
				if err := memoryJSON(c.OutOrStdout(), rows); err != nil {
					return false, err
				}
				summary, rev := resealCard(rows, target)
				return confirmSchedulerChange(c, "memory_reseal", summary, rev)
			})
			if err != nil || !ok {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "Resealed memory for %s\n", target)
			return err
		})

	prune := command("prune", "Remove authenticated expired and retired items", cobra.NoArgs,
		func(c *cobra.Command, s *memory.Store, _ []string) error {
			n, err := s.Prune(c.Context())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "Pruned %d items\n", n)
			return err
		})
	root.AddCommand(list, inspect, add, export, reseal, prune,
		transition("confirm", "Mark a current item active and operator-verified", (*memory.Store).Confirm),
		transition("retire", "Retire an item and exclude it from recall", (*memory.Store).Retire))
	return root
}

func memoryRequired(c *cobra.Command, names ...string) {
	for _, name := range names {
		if err := c.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
}

func displayMemoryItem(i memory.Inspection) memory.Inspection {
	i.ID, i.TargetID, i.Environment = safeLine(i.ID), safeLine(i.TargetID), safeLine(i.Environment)
	i.Kind, i.Status, i.Trust = memory.Kind(safeLine(string(i.Kind))), memory.Status(safeLine(string(i.Status))), memory.Trust(safeLine(string(i.Trust)))
	i.EffectiveStatus, i.EffectiveTrust = memory.Status(safeLine(string(i.EffectiveStatus))), memory.Trust(safeLine(string(i.EffectiveTrust)))
	i.Provenance.Source = memory.Source(safeLine(string(i.Provenance.Source)))
	i.Provenance.SessionID, i.Provenance.Taint = safeLine(i.Provenance.SessionID), safeLine(i.Provenance.Taint)
	i.Digest, i.MAC, i.Reason = safeLine(i.Digest), safeLine(i.MAC), safeLine(i.Reason)
	lines := strings.Split(secrets.Mask(i.Body), "\n")
	for n := range lines {
		lines[n] = termui.SanitizeLine(lines[n])
	}
	i.Body = secrets.Mask(strings.Join(lines, "\n"))
	return i
}

func memoryRows(ctx context.Context, s *memory.Store, opts memory.ListOptions) ([]memory.Inspection, error) {
	rows, err := s.List(ctx, opts)
	for n := range rows {
		rows[n] = displayMemoryItem(rows[n])
	}
	return rows, err
}

func memoryDetails(i memory.Inspection) string {
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return "none"
		}
		return t.Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("ID: %s\nTarget: %s\nEnvironment: %s\nKind: %s\nStatus: %s\nTrust: %s\n"+
		"Source: %s\nSession: %q\nTaint: %q\nCreated: %s\nUpdated: %s\nExpires: %s\nDigest: %s\nMAC: %s\nMAC valid: %t\n"+
		"Effective status: %s\nEffective trust: %s\nLive: %t\nReason: %q\nBody: %q\n",
		i.ID, i.TargetID, i.Environment, i.Kind, i.Status, i.Trust, i.Provenance.Source, i.Provenance.SessionID, i.Provenance.Taint,
		stamp(i.CreatedAt), stamp(i.UpdatedAt), stamp(i.ExpiresAt), i.Digest, i.MAC, i.MACValid,
		i.EffectiveStatus, i.EffectiveTrust, i.Live, i.Reason, i.Body)
}

func memoryJSON(w io.Writer, value any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(value)
}

func memoryTable(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0) }

// resealCard describes a reseal: discarding rows cannot be undone.
func resealCard(rows []memory.Inspection, target string) (string, approval.Reversibility) {
	discard := 0
	for _, r := range rows {
		if r.Reason == memory.ResealDiscardReason {
			discard++
		}
	}
	if discard == 0 {
		return fmt.Sprintf("Re-signs %d %s for %s.", len(rows), pluralize(len(rows), "entry", "entries"), target), approval.Reversible
	}
	return fmt.Sprintf("Discards %d %s that failed %s integrity check (cannot be undone); re-signs %d.",
		discard, pluralize(discard, "entry", "entries"), pluralize(discard, "its", "their"), len(rows)-discard), approval.Irreversible
}
