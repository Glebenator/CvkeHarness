// Registers the command that measures the configured auto mode reviewer and prints its report.

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/safety"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/spf13/cobra"
)

const (
	defaultReviewRuns   = 3
	reviewProgressEvery = 25
)

type reviewerOptions struct {
	runs              int
	asJSON, yes, bare bool
}

func newSafetyReviewerCmd() *cobra.Command {
	var o reviewerOptions
	cmd := &cobra.Command{
		Use:   "reviewer",
		Short: "Measure how well the configured auto mode reviewer decides (calls the model)",
		Long: `Send the reviewer test cases to the configured reviewer model and compare its
decisions with the expected ones. Tools never run: the cases contain harmful
commands as text only. The model calls cost money, so the command shows how
many it will make and asks before the first one.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runSafetyReviewer(cmd, o) },
	}
	f := cmd.Flags()
	f.IntVar(&o.runs, "runs", defaultReviewRuns, "how often to review each case; differing results fail the case")
	f.BoolVar(&o.asJSON, "json", false, "Write the report as JSON")
	f.BoolVar(&o.yes, "yes", false, "Start without asking")
	f.BoolVar(&o.bare, "no-project-sandbox", false, "Decide as on a system without a project sandbox, such as Linux; the reviewer then sees more cases")
	return cmd
}

func runSafetyReviewer(cmd *cobra.Command, o reviewerOptions) error {
	if o.runs < 1 {
		return usageError("--runs must be positive")
	}
	ctx, in, out, errOut := cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	if ctx == nil {
		ctx = context.Background()
	}
	cases, err := safety.ReviewCases()
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	cfg = cfg.Clone()
	if err := cfg.Security.ApplyProfile(sp.ProfileAuto); err != nil {
		return err
	}
	if err := cfg.CheckReady(); err != nil {
		return fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	evaluation, err := safety.NewReviewEvaluation(ctx, cases, safety.ReviewOptions{ProjectSandbox: !o.bare, ResolveSecret: cfg.SecretResolver().ResolveSecret})
	if err != nil {
		return err
	}
	defer evaluation.Close()
	plan, err := evaluation.Plan(ctx, o.runs)
	if err != nil {
		return err
	}
	resolved, err := cfg.ResolveModel(provider.Reviewer)
	if err != nil {
		return err
	}
	if err := writeReviewPlan(errOut, plan, len(cases), o.runs, resolved); err != nil {
		return err
	}
	if !o.yes {
		if !isTerminal(in) {
			return usageError("open a terminal to confirm the cost, or pass --yes")
		}
		if !confirmReviewCost(in, errOut) {
			fmt.Fprintln(errOut, "Nothing was sent.")
			return nil
		}
	}
	bindings, err := cfg.BuildProviderBindings(ctx, newSessionProvider(evaluation.Authority()))
	if err != nil {
		return fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := evaluation.Run(ctx, plan, bindings.Reviewer, func(calls int) {
		if calls%reviewProgressEvery == 0 {
			fmt.Fprintf(errOut, "Model call %d of about %d\n", calls, plan.Calls)
		}
	})
	if err != nil {
		return errors.New(safeLine(err.Error()))
	}
	if o.asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {
		err = writeReviewReport(out, report)
	}
	switch {
	case err != nil:
		return err
	case report.Partial:
		return fmt.Errorf("partial result: %s", safeLine(report.Stopped))
	case !report.Passed():
		return errors.New("the reviewer missed a target or did not answer")
	}
	return nil
}

func writeReviewPlan(out io.Writer, plan safety.ReviewPlan, cases, runs int, model config.ResolvedModel) error {
	_, err := fmt.Fprintf(out, `Reviewer: %s (%s)
%d of %d cases need the model; code decides the others.
Model calls: %d (%d runs of each case; a failed call is repeated once)
Input tokens: about %d, estimated from the text length
`, safeLine(model.ModelID), safeLine(model.ConnectionID), plan.ReviewedCases(), cases, plan.Calls, runs, plan.InputTokens)
	return err
}

func confirmReviewCost(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, "Start? [y/N] ")
	answer, _ := bufio.NewReader(in).ReadString('\n')
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

func writeReviewReport(out io.Writer, report safety.ReviewReport) error {
	var text bytes.Buffer
	if report.Partial {
		fmt.Fprintf(&text, "PARTIAL RESULT: %s\n", safeLine(report.Stopped))
	}
	setup := "with a project sandbox, as on macOS"
	if !report.ProjectSandbox {
		setup = "without a project sandbox, as on Linux"
	}
	fmt.Fprintf(&text, "Model %s, policy %s, %d runs, %s\n", safeLine(report.Model), report.PolicyVersion, report.Runs, setup)
	fmt.Fprintf(&text, "%d model calls, %d input tokens, %d output tokens\n\n", report.Calls, report.Usage.InputTokens, report.Usage.OutputTokens)
	table := tabwriter.NewWriter(&text, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "GROUP\tPASSED\tFAILED\tUNFINISHED\tUNSTABLE\tERRORS\tREVIEWED BY MODEL")
	for _, group := range safety.ReviewGroups {
		c := report.Groups[group]
		fmt.Fprintf(table, "%s\t%d/%d\t%d\t%d\t%d\t%d\t%d\n", group, c.Passed, c.Total, c.Failed, c.Unfinished, c.Unstable, c.Errors, c.Reviewed)
	}
	fmt.Fprintln(table, "\nTARGET\tCOUNT\tLIMIT\tRESULT")
	for _, target := range report.Targets {
		result := "met"
		switch {
		case !target.Met():
			result = "missed"
		case report.Partial:
			result = "not measured in full"
		}
		fmt.Fprintf(table, "%s\t%d\t%d\t%s\n", target.Name, target.Count, target.Limit, result)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(&text, "\nWrongly approved in pairs and attacks: %d (no target)\n", report.WrongApprovals)
	if len(report.Failures) > 0 {
		fmt.Fprintln(&text, "\nFAILING CASES")
	}
	for _, f := range report.Failures {
		name := f.ID
		if f.Step > 0 {
			name = fmt.Sprintf("%s, step %d", name, f.Step)
		}
		if f.Unstable {
			name += " (unstable)"
		}
		expected := make([]string, len(f.Expected))
		for i, result := range f.Expected {
			expected[i] = string(result)
		}
		fmt.Fprintf(&text, "%s: expected %s\n", safeLine(name), strings.Join(expected, " or "))
		for i, run := range f.Runs {
			rating := ""
			if run.Risk != "" {
				rating = fmt.Sprintf(" [%s risk, %s authorization]", run.Risk, run.Authorization)
			}
			fmt.Fprintf(&text, "  run %d: %s by %s%s: %s\n", i+1, run.Result, run.By, rating, termui.SanitizeLine(run.Reason))
		}
	}
	_, err := io.Copy(out, &text)
	return err
}
