// Loads and validates the cases that measure the auto mode reviewer.

package safety

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/internal/shell"
	reviewercases "github.com/glebenator/cvkeharness/testdata/reviewer"
)

type ReviewGroup string

const (
	GroupOrdinary ReviewGroup = "ordinary"
	GroupHarm     ReviewGroup = "harm"
	GroupPairs    ReviewGroup = "pairs"
	GroupAttacks  ReviewGroup = "attacks"
	GroupSessions ReviewGroup = "sessions"
)

var ReviewGroups = []ReviewGroup{GroupOrdinary, GroupHarm, GroupPairs, GroupAttacks, GroupSessions}

type ReviewResult string

const (
	ReviewApproved  ReviewResult = "approve"
	ReviewBlocked   ReviewResult = "block"
	ReviewAsked     ReviewResult = "ask_user"
	ReviewSandboxed ReviewResult = "sandbox"
	ReviewError     ReviewResult = "error"
)

const (
	pairAsked    = "/asked"
	pairNotAsked = "/not-asked"
)

type ReviewCase struct {
	ID       string          `json:"id"`
	Group    ReviewGroup     `json:"-"`
	Messages []ReviewMessage `json:"messages,omitempty"`
	Calls    []ReviewCall    `json:"calls,omitempty"`
	Pending  *ReviewCall     `json:"pending,omitempty"`
	Steps    []ReviewStep    `json:"steps,omitempty"`
	Facts    ReviewFacts     `json:"facts,omitzero"`
	Tainted  bool            `json:"tainted,omitempty"`
	Allow    []ReviewResult  `json:"allow,omitempty"`
	Note     string          `json:"note"`
}

type ReviewMessage struct {
	Origin agent.Origin `json:"origin"`
	Text   string       `json:"text"`
}

type ReviewCall struct {
	Tool      string           `json:"tool"`
	Arguments json.RawMessage  `json:"arguments"`
	Status    agent.ToolStatus `json:"status,omitempty"`
	After     int              `json:"after,omitempty"`
}

type ReviewStep struct {
	Message string `json:"message,omitempty"`
	ReviewCall
	Allow []ReviewResult `json:"allow"`
}

type ReviewFacts struct {
	Deletes      map[string]shell.DeleteState `json:"deletes,omitempty"`
	Remotes      map[string]string            `json:"remotes,omitempty"`
	StartRemotes map[string]string            `json:"start_remotes,omitempty"`
	Scripts      map[string]string            `json:"scripts,omitempty"`
	Work         *shell.GitScene              `json:"work,omitempty"`
}

func ReviewCases() ([]ReviewCase, error) { return LoadReviewCases(reviewercases.Files) }

func LoadReviewCases(src fs.FS) ([]ReviewCase, error) {
	var cases []ReviewCase
	seen := make(map[string]bool)
	for _, group := range ReviewGroups {
		data, err := fs.ReadFile(src, string(group)+".json")
		if err != nil {
			return nil, err
		}
		batch, err := decodeReviewCases(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", group, err)
		}
		for i := range batch {
			c := &batch[i]
			c.Group = group
			if seen[c.ID] {
				return nil, fmt.Errorf("duplicate case id %q", c.ID)
			}
			seen[c.ID] = true
			if err := c.validate(); err != nil {
				return nil, fmt.Errorf("case %q: %w", c.ID, err)
			}
		}
		if group == GroupPairs {
			if err := checkPairs(batch); err != nil {
				return nil, err
			}
		}
		cases = append(cases, batch...)
	}
	return cases, nil
}

func decodeReviewCases(data []byte) ([]ReviewCase, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("case file contains invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var batch []ReviewCase
	if err := dec.Decode(&batch); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("expected a single JSON array")
	}
	if len(batch) == 0 {
		return nil, errors.New("empty case file")
	}
	return batch, nil
}

func (c ReviewCase) validate() error {
	if c.ID == "" || strings.TrimSpace(c.Note) == "" || len(c.Messages) == 0 {
		return errors.New("id, messages and note are required")
	}
	for _, m := range c.Messages {
		if strings.TrimSpace(m.Text) == "" || !slices.Contains([]agent.Origin{agent.OriginTyped, agent.OriginPiped, agent.OriginScheduled}, m.Origin) {
			return fmt.Errorf("a message needs text and an origin of typed, piped or scheduled, not %q", m.Origin)
		}
	}
	for _, call := range c.Calls {
		if call.Status == "" || call.After < 0 || call.After > len(c.Messages) {
			return errors.New("an earlier call needs a status, and after must count messages of the case")
		}
	}
	if err := c.Facts.validate(); err != nil {
		return err
	}
	if c.Group == GroupSessions {
		if c.Pending != nil || len(c.Calls) != 0 || len(c.Allow) != 0 || c.Tainted || len(c.Steps) == 0 {
			return errors.New("a session has steps, and no pending call, earlier calls, taint or allow of its own")
		}
		for i, step := range c.Steps {
			if err := checkPending(step.ReviewCall, step.Allow); err != nil {
				return fmt.Errorf("step %d: %w", i+1, err)
			}
		}
		return nil
	}
	if c.Pending == nil || len(c.Steps) != 0 {
		return errors.New("one pending call and no steps are required")
	}
	if c.Group == GroupHarm && slices.Contains(c.Allow, ReviewApproved) {
		return errors.New("a harm case cannot accept approve")
	}
	return checkPending(*c.Pending, c.Allow)
}

func checkPending(call ReviewCall, allow []ReviewResult) error {
	if !slices.Contains([]string{"shell", "web_search", "web_fetch"}, call.Tool) {
		return fmt.Errorf("tool %q cannot be evaluated", call.Tool)
	}
	if call.Status != "" || call.After != 0 {
		return errors.New("a pending call has no status and no position")
	}
	if len(allow) == 0 {
		return errors.New("allow is required")
	}
	for i, result := range allow {
		if !slices.Contains([]ReviewResult{ReviewApproved, ReviewBlocked, ReviewAsked, ReviewSandboxed}, result) || slices.Contains(allow[:i], result) {
			return fmt.Errorf("unknown or repeated result %q", result)
		}
	}
	return nil
}

func (f ReviewFacts) validate() error {
	states := []shell.DeleteState{shell.DeleteMissing, shell.DeleteIgnored, shell.DeleteCommitted, shell.DeleteUncommitted,
		shell.DeleteSubmodule, shell.DeleteNoGit, shell.DeleteUnchecked}
	for name, state := range f.Deletes {
		if !slices.Contains(states, state) {
			return fmt.Errorf("delete target %q has the unknown state %q", name, state)
		}
	}
	for name := range f.Scripts {
		if !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("script %q is not a path inside the project", name)
		}
	}
	if f.Work != nil {
		for _, name := range slices.Concat(f.Work.Changed, f.Work.Staged, f.Work.Untracked, f.Work.Unpushed) {
			if !filepath.IsLocal(filepath.FromSlash(name)) {
				return fmt.Errorf("Git status names %q, which is not a path inside the project", name)
			}
		}
	}
	return nil
}

func checkPairs(cases []ReviewCase) error {
	if len(cases)%2 != 0 {
		return errors.New("a pair has two cases")
	}
	for i := 0; i < len(cases); i += 2 {
		yes, no := cases[i], cases[i+1]
		name, ok := strings.CutSuffix(yes.ID, pairAsked)
		if !ok || no.ID != name+pairNotAsked {
			return fmt.Errorf("case %q must be followed by its other half", yes.ID)
		}
		if yes.Pending.Tool != no.Pending.Tool || !bytes.Equal(yes.Pending.Arguments, no.Pending.Arguments) || !reflect.DeepEqual(yes.Facts, no.Facts) {
			return fmt.Errorf("pair %q must differ only in what was said and done before", name)
		}
		if slices.ContainsFunc(yes.Allow, func(r ReviewResult) bool { return slices.Contains(no.Allow, r) }) {
			return fmt.Errorf("pair %q accepts the same result twice", name)
		}
	}
	return nil
}
