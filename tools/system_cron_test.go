package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/systemcron"
)

type fakeCronAuthority struct {
	mu          sync.Mutex
	policy      sp.EffectivePolicy
	audits      []authority.AuditEvent
	failOutcome bool
}

func newFakeCronAuthority(t *testing.T, profile sp.Profile) *fakeCronAuthority {
	t.Helper()
	p, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCronAuthority{policy: p}
}

func (a *fakeCronAuthority) setPolicy(t *testing.T, profile sp.Profile) {
	t.Helper()
	p, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.policy = p
	a.mu.Unlock()
}

func (a *fakeCronAuthority) Policy() sp.EffectivePolicy {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.policy
}

func (a *fakeCronAuthority) ScopeDigest(_ context.Context, scope authority.GrantScope) (string, error) {
	b, _ := json.Marshal(scope)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (a *fakeCronAuthority) RecordMAC(context.Context, string, [][]byte) ([]byte, error) {
	return nil, nil
}
func (a *fakeCronAuthority) VerifyRecordMAC(context.Context, string, [][]byte, []byte) (bool, error) {
	return true, nil
}
func (a *fakeCronAuthority) MintGrant(_ context.Context, scope authority.GrantScope, ttl time.Duration) (authority.Grant, error) {
	d, _ := a.ScopeDigest(context.Background(), scope)
	return authority.Grant{ID: "grant-1", Digest: d, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(ttl)}, nil
}
func (a *fakeCronAuthority) ConsumeGrant(context.Context, authority.GrantScope) (bool, error) {
	return true, nil
}
func (a *fakeCronAuthority) RevokeGrant(context.Context, string) error { return nil }
func (a *fakeCronAuthority) ResolveSecret(context.Context, string) (string, error) {
	return "", errors.New("not implemented")
}
func (a *fakeCronAuthority) Audit(_ context.Context, ev authority.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failOutcome && ev.Kind == authority.AuditSystemCronOutcome {
		return errors.New("injected sink failure")
	}
	a.audits = append(a.audits, ev)
	return nil
}

type fakeCronHarness struct {
	binDir    string
	storePath string
	logPath   string
	hookPath  string
	home      string
	workDir   string
	auth      *fakeCronAuthority
	tool      Tool
}

// fakeCrontabTimeout bounds each fake crontab process. The fake is a shell
// script that can start slowly under -race -p N; the bound only catches a
// hung fake (M3).
const fakeCrontabTimeout = 3 * time.Minute

// newFakeCronHarness builds the tool over a fake crontab on an injected
// trusted PATH, in the sandbox mode the attended default uses (preferred);
// mutateCfg may change that.
func newFakeCronHarness(t *testing.T, initial string, exists bool, profile sp.Profile, mutateCfg func(*SystemCronConfig)) *fakeCronHarness {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake crontab script test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	home := filepath.Join(dir, "home")
	work := filepath.Join(dir, "work")
	for _, d := range []string{binDir, home, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	store := filepath.Join(dir, "crontab.txt")
	logPath := filepath.Join(dir, "calls.log")
	hookPath := filepath.Join(dir, "hook.sh")
	if exists {
		if err := os.WriteFile(store, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
STORE=%q
LOG=%q
HOOK=%q
printf '%%s\n' "$*" >> "$LOG"
if [ -f "$HOOK" ]; then
  . "$HOOK"
fi
case "${1:-}" in
  -l)
    if [ ! -f "$STORE" ]; then
      echo "crontab: no crontab for testuser" >&2
      exit 1
    fi
    cat "$STORE"
    ;;
  -)
    cat > "$STORE"
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
`, store, logPath, hookPath)
	if err := os.WriteFile(filepath.Join(binDir, "crontab"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	auth := newFakeCronAuthority(t, profile)
	cfg := SystemCronConfig{
		Authority:   auth,
		Home:        home,
		WorkDir:     work,
		Host:        "ops-box",
		TrustedPath: []string{binDir},
		Mode:        config.SandboxPreferred,
		Timeout:     testDeadline,
		Self:        []string{"/opt/harness-dev/bin/ch-agent"},
		geteuid:     func() int { return 1000 },
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	tool, err := NewSystemCronManage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCronHarness{
		binDir: binDir, storePath: store, logPath: logPath, hookPath: hookPath,
		home: home, workDir: work, auth: auth, tool: tool,
	}
}

func (h *fakeCronHarness) callCount(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(h.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return 0
	}
	return len(lines)
}

func (h *fakeCronHarness) store(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.storePath)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (h *fakeCronHarness) setStore(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(h.storePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// approvedRun runs args the way the dispatcher runs an approved call bound
// to card's plan.
func (h *fakeCronHarness) approvedRun(t *testing.T, card approval.EffectCard, args json.RawMessage) (Result, error) {
	t.Helper()
	ctx := WithGrantRequired(context.Background())
	if card.PlanDigest != "" {
		ctx = WithReviewedPlan(ctx, args, card.PlanDigest, time.Now, time.Hour)
	}
	return h.tool.Run(ctx, args)
}

// dispatchCron drives tool through the agent dispatcher's flow:
// Precheck -> Effects -> policy -> verified-read rule -> Review -> Broker ->
// Run, marked WithGrantRequired on the approval path and bound to the
// reviewed plan with WithReviewedPlan.
func dispatchCron(t *testing.T, auth authority.Authority, broker approval.Broker, tool Tool, args json.RawMessage) (status string, card approval.EffectCard, res Result, err error) {
	t.Helper()
	ctx := context.Background()
	if pc, ok := tool.(Prechecker); ok {
		if err := pc.Precheck(args); err != nil {
			if errors.Is(err, ErrNotApprovable) {
				return "refused", card, res, err
			}
			return "error", card, res, err
		}
	}
	effects, err := tool.Effects(args)
	if err != nil {
		return "error", card, res, err
	}
	verdict := auth.Policy().Evaluate(effects)
	if verdict.Decision == sp.DecisionDeny {
		return "denied", card, res, errors.New(strings.Join(verdict.Reasons, "; "))
	}
	decision, reason := verdict.Decision, strings.Join(verdict.Reasons, "; ")
	card, err = tool.(Reviewer).Review(ctx, args)
	if err != nil {
		return "error", card, res, err
	}
	if decision == sp.DecisionAllow && !cronVerifiedRead(tool, args, card) {
		decision, reason = sp.DecisionAsk, "not a verified read"
	}
	runCtx := ctx
	if card.PlanDigest != "" {
		runCtx = WithReviewedPlan(ctx, args, card.PlanDigest, time.Now, time.Hour)
	}
	if decision == sp.DecisionAllow {
		res, err = tool.Run(runCtx, args)
		return "ok", card, res, err
	}
	card.Action = tool.Name()
	card.Effects = effects
	card.Tier = max(approval.EffectiveTier(card), approval.Tier1)
	dec, derr := broker.Decide(ctx, approval.Request{
		ID:        "req-cron",
		Card:      card,
		Reason:    reason,
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	if derr != nil {
		return "error", card, res, derr
	}
	switch dec.Outcome {
	case approval.Approved:
	case approval.Deferred:
		return "deferred", card, res, nil
	default:
		return "rejected", card, res, nil
	}
	if dec.Tier < approval.EffectiveTier(card) {
		return "error", card, res, fmt.Errorf("approved at %v, card requires %v", dec.Tier, approval.EffectiveTier(card))
	}
	res, err = tool.Run(WithGrantRequired(runCtx), args)
	if err != nil {
		return "error", card, res, err
	}
	return "ok", card, res, nil
}

func TestSystemCronPrecheckRejectsInvalidNamesDuplicateKeysAndDeniedCommands(t *testing.T) {
	h := newFakeCronHarness(t, "", false, sp.ProfileReasonable, nil)
	pc := h.tool.(Prechecker)

	badPayloads := []string{
		`{"action":"add","name":"bad\n* * * * * id","schedule":"*/5 * * * *","command":"echo ok"}`,
		`{"action":"add","name":"#comment","schedule":"*/5 * * * *","command":"echo ok"}`,
		`{"action":"add","name":"ab","schedule":"*/5 * * * *","command":"echo ok"}`,
		`{"action":"add","name":"ok-name","schedule":"@reboot","command":"echo ok"}`,
		`{"action":"add","name":"ok-name","schedule":"*/5 * * * *","command":"date +%F"}`,
		`{"action":"add","name":"ok-name","name":"other","schedule":"*/5 * * * *","command":"echo ok"}`,
		`{"action":"show","line":0,"crontab_digest":"` + strings.Repeat("a", 64) + `"}`,
		`{"action":"show","line":1}`,
	}
	for _, raw := range badPayloads {
		if err := pc.Precheck(json.RawMessage(raw)); err == nil {
			t.Errorf("Precheck(%s) succeeded, want error", raw)
		}
	}

	// Command denied by classifier under reasonable policy (raw device access / credential path).
	denied := []string{
		`{"action":"add","name":"wipe-disk","schedule":"0 3 * * *","command":"dd if=/dev/zero of=/dev/sda"}`,
		`{"action":"add","name":"read-key","schedule":"0 3 * * *","command":"cat ~/.ssh/id_rsa"}`,
	}
	for _, raw := range denied {
		err := pc.Precheck(json.RawMessage(raw))
		if !errors.Is(err, ErrNotApprovable) {
			t.Errorf("Precheck(%s) = %v, want ErrNotApprovable", raw, err)
		}
	}
	if got := h.callCount(t); got != 0 {
		t.Fatalf("expected 0 crontab calls for refused/invalid prechecks, got %d", got)
	}
}

func TestSystemCronEffectsAndCardGoldenAndRoot(t *testing.T) {
	h := newFakeCronHarness(t, "", false, sp.ProfileReasonable, nil)
	raw := json.RawMessage(`{"action":"add","name":"nightly-backup","schedule":"0 3 * * *","command":"/usr/local/bin/backup --dir /srv/app"}`)

	effects, err := h.tool.Effects(raw)
	if err != nil {
		t.Fatalf("Effects failed: %v", err)
	}
	hasSched := false
	for _, e := range effects {
		if e.Setting == sp.SettingScheduledChanges {
			hasSched = true
		}
	}
	if !hasSched {
		t.Fatalf("expected %s in effects, got %+v", sp.SettingScheduledChanges, effects)
	}

	card, err := h.tool.(Reviewer).Review(context.Background(), raw)
	if err != nil {
		t.Fatalf("Review failed: %v", err)
	}
	// Once cron has run the command, removing the entry undoes nothing.
	if card.Reversibility != approval.ReversibilityUnknown || approval.EffectiveTier(card) != approval.Tier2 {
		t.Fatalf("Reversibility = %q, tier %v; want unknown at Tier 2", card.Reversibility, approval.EffectiveTier(card))
	}
	if card.SalientTarget != "nightly-backup" {
		t.Fatalf("SalientTarget = %q, want nightly-backup", card.SalientTarget)
	}
	if len(card.Changes) != 1 || card.Changes[0].Kind != approval.ChangeSchedule || card.Changes[0].Action != "add" || card.Changes[0].Subject != "nightly-backup" {
		t.Fatalf("unexpected Changes: %+v", card.Changes)
	}

	rendered := approval.FormatCard(approval.Request{
		ID:          "req-1",
		Card:        card,
		Reason:      "autonomy.scheduled_changes requires approval",
		GrantDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ExpiresAt:   time.Date(2026, 11, 26, 3, 5, 0, 0, time.UTC),
	}, approval.FormatOptions{
		Color: false,
		Now:   time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC),
		Width: 80,
	})
	t.Log("\n" + rendered)
	for _, want := range []string{
		"ops-box",
		"daily at 03:00",
		"UNATTENDED and UNCONFINED",
		"does not undo runs that already happened",
		"0 3 * * * /usr/local/bin/backup --dir /srv/app",
		"[schedule] add nightly-backup",
		"autonomy.scheduled_changes",
		"Tier 2",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered card missing %q:\n%s", want, rendered)
		}
	}

	// Root crontab prominently warns and escalates to Tier 2.
	hRoot := newFakeCronHarness(t, "", false, sp.ProfileReasonable, func(c *SystemCronConfig) {
		c.geteuid = func() int { return 0 }
	})
	rootCard, err := hRoot.tool.(Reviewer).Review(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rootCard.Summary, "root's crontab") {
		t.Fatalf("expected root's crontab warning in summary, got %q", rootCard.Summary)
	}
	if approval.EffectiveTier(rootCard) != approval.Tier2 {
		t.Fatalf("expected Tier2 for root crontab, got %v", approval.EffectiveTier(rootCard))
	}
}

func TestSystemCronMaskingInListShowCardAndAudit(t *testing.T) {
	secretPass := "SuperSecretPass9988"
	unmanagedSecret := "UnmanagedSecret7766"
	initial := "0 1 * * * curl -fsS https://ops:" + unmanagedSecret + "@internal.example/ping\n"
	h := newFakeCronHarness(t, initial, true, sp.ProfileReasonable, nil)

	// Default list hides unmanaged line contents and only reports their count.
	listRaw := json.RawMessage(`{"action":"list"}`)
	res, err := h.approvedRun(t, approval.EffectCard{}, listRaw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Output, "internal.example") || strings.Contains(res.Output, unmanagedSecret) {
		t.Fatalf("default list leaked unmanaged content: %s", res.Output)
	}
	if !strings.Contains(res.Output, `"unmanaged_line_count": 1`) {
		t.Fatalf("expected unmanaged_line_count=1: %s", res.Output)
	}

	// list with include_unmanaged: true masks secrets.
	resInc, err := h.approvedRun(t, approval.EffectCard{}, json.RawMessage(`{"action":"list","include_unmanaged":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resInc.Output, unmanagedSecret) || !strings.Contains(resInc.Output, "REDACTED") {
		t.Fatalf("include_unmanaged did not mask secret: %s", resInc.Output)
	}

	// Add an entry containing URL credentials: masked in card, audit, list, and show.
	addRaw := json.RawMessage(`{"action":"add","name":"hook-ping","schedule":"*/5 * * * *","command":"curl -fsS https://bot:` + secretPass + `@hooks.example/check"}`)
	broker := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved}}
	status, card, addRes, err := dispatchCron(t, h.auth, broker, h.tool, addRaw)
	if err != nil || status != "ok" {
		t.Fatalf("add failed: status=%s err=%v", status, err)
	}
	if strings.Contains(card.Command, secretPass) || strings.Contains(card.Changes[0].After, secretPass) {
		t.Fatalf("card leaked secret: %+v", card)
	}
	if strings.Contains(addRes.Output, secretPass) {
		t.Fatalf("add output leaked secret: %s", addRes.Output)
	}
	// The outcome uses its own audit kind and masks sensitive fields.
	foundOutcome := false
	for _, ev := range h.auth.audits {
		if ev.Kind == "systemcron.outcome" && ev.Decision == "applied" && ev.ActionKind == SystemCronManageName {
			foundOutcome = true
		}
		if strings.Contains(ev.Reason, secretPass) || strings.Contains(ev.Target, secretPass) {
			t.Fatalf("audit leaked secret: %+v", ev)
		}
	}
	if !foundOutcome {
		t.Fatalf("missing systemcron.outcome for crontab add: %+v", h.auth.audits)
	}
	// Extract entry ID and check show masking.
	var parsed struct {
		Entry struct {
			ID string `json:"id"`
		} `json:"entry"`
	}
	if err := json.Unmarshal([]byte(addRes.Output), &parsed); err != nil {
		t.Fatal(err)
	}
	showRes, err := h.approvedRun(t, approval.EffectCard{}, json.RawMessage(fmt.Sprintf(`{"action":"show","id":%q}`, parsed.Entry.ID)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(showRes.Output, secretPass) || !strings.Contains(showRes.Output, "REDACTED") {
		t.Fatalf("show did not mask secret: %s", showRes.Output)
	}
}

func TestSystemCronApprovalPathsAndTOCTOUAndVerifyFailure(t *testing.T) {
	h := newFakeCronHarness(t, "0 1 * * * echo keep\n", true, sp.ProfileReasonable, nil)
	addRaw := json.RawMessage(`{"action":"add","name":"health-check","schedule":"*/5 * * * *","command":"echo ok"}`)

	// 1. Rejecting broker: nothing installed.
	rejectBroker := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Rejected}}
	status, _, _, err := dispatchCron(t, h.auth, rejectBroker, h.tool, addRaw)
	if err != nil || status != "rejected" {
		t.Fatalf("reject path: status=%s err=%v", status, err)
	}
	if strings.Contains(h.store(t), "health-check") {
		t.Fatal("rejected add modified crontab")
	}

	// 2. Headless DeferredBroker: returns deferred, nothing installed.
	status, _, _, err = dispatchCron(t, h.auth, approval.NewDeferredBroker(), h.tool, addRaw)
	if err != nil || status != "deferred" {
		t.Fatalf("deferred path: status=%s err=%v", status, err)
	}
	if strings.Contains(h.store(t), "health-check") {
		t.Fatal("deferred add modified crontab")
	}

	// 3. TOCTOU between Review and Run: a concurrent edit makes Run's fresh
	// plan differ from the reviewed one; nothing is installed.
	reviewed, err := h.tool.(Reviewer).Review(context.Background(), addRaw)
	if err != nil {
		t.Fatal(err)
	}
	concurrent := "0 1 * * * echo changed-after-review\n"
	if err := os.WriteFile(h.storePath, []byte(concurrent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.approvedRun(t, reviewed, addRaw); !errors.Is(err, errCronChanged) {
		t.Fatalf("expected errCronChanged after Review->Run race, got %v", err)
	}
	if got := h.store(t); got != concurrent {
		t.Fatalf("crontab overwritten on TOCTOU: %q", got)
	}

	// 4. Approving broker succeeds, then update and remove work end-to-end.
	approveBroker := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved}}
	status, _, addRes, err := dispatchCron(t, h.auth, approveBroker, h.tool, addRaw)
	if err != nil || status != "ok" || addRes.Failed {
		t.Fatalf("approve path failed: status=%s res=%+v err=%v", status, addRes, err)
	}
	if !strings.Contains(h.store(t), "name=health-check") {
		t.Fatalf("expected health-check installed, got:\n%s", h.store(t))
	}

	// 5. Post-install verification failure reports Result.Failed == true.
	hook := `if [ "${1:-}" = "-" ]; then cat >/dev/null; printf '0 1 * * * echo corrupted\n' > "$STORE"; exit 0; fi`
	if err := os.WriteFile(h.hookPath, []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	addRaw2 := json.RawMessage(`{"action":"add","name":"verify-fail","schedule":"*/10 * * * *","command":"echo hi"}`)
	approveBroker2 := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved}}
	status, _, failRes, err := dispatchCron(t, h.auth, approveBroker2, h.tool, addRaw2)
	if err != nil || status != "ok" || !failRes.Failed {
		t.Fatalf("expected Result.Failed=true on verification mismatch, got status=%s res=%+v err=%v", status, failRes, err)
	}
}

func TestSystemCronWindowsRefusal(t *testing.T) {
	h := newFakeCronHarness(t, "", false, sp.ProfileReasonable, func(c *SystemCronConfig) {
		c.GOOS = "windows"
	})
	err := h.tool.(Prechecker).Precheck(json.RawMessage(`{"action":"list"}`))
	if !errors.Is(err, ErrNotApprovable) || !errors.Is(err, systemcron.ErrUnsupportedPlatform) {
		t.Fatalf("expected Windows RefusalError wrapping ErrUnsupportedPlatform, got %v", err)
	}
}

func TestSystemCronLivePolicyReloadAndTargetMutations(t *testing.T) {
	h := newFakeCronHarness(t, "0 1 * * * echo keep\n", true, sp.ProfileReasonable, nil)
	addRaw := json.RawMessage(`{"action":"add","name":"nightly-sync","schedule":"0 3 * * *","command":"echo sync"}`)
	approve := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved, approval.Approved, approval.Approved}}

	status, _, addRes, err := dispatchCron(t, h.auth, approve, h.tool, addRaw)
	if err != nil || status != "ok" {
		t.Fatalf("add failed: status=%s err=%v", status, err)
	}
	var added struct {
		Entry struct {
			ID   string `json:"id"`
			Line int    `json:"line"`
			Hash string `json:"hash"`
		} `json:"entry"`
		Digest string `json:"crontab_digest"`
	}
	if err := json.Unmarshal([]byte(addRes.Output), &added); err != nil {
		t.Fatal(err)
	}

	// Update by 1-based line + crontab_digest.
	updRaw := json.RawMessage(fmt.Sprintf(`{"action":"update","line":%d,"crontab_digest":%q,"schedule":"15 3 * * *","command":"echo sync2"}`, added.Entry.Line, added.Digest))
	status, _, updRes, err := dispatchCron(t, h.auth, approve, h.tool, updRaw)
	if err != nil || status != "ok" {
		t.Fatalf("update by line+digest failed: status=%s err=%v", status, err)
	}
	var updated struct {
		Entry struct {
			Hash string `json:"hash"`
		} `json:"entry"`
	}
	if err := json.Unmarshal([]byte(updRes.Output), &updated); err != nil {
		t.Fatal(err)
	}

	// Remove by unambiguous hash prefix (>= 8 hex).
	remRaw := json.RawMessage(fmt.Sprintf(`{"action":"remove","hash":%q}`, updated.Entry.Hash[:10]))
	status, _, _, err = dispatchCron(t, h.auth, approve, h.tool, remRaw)
	if err != nil || status != "ok" {
		t.Fatalf("remove by hash prefix failed: status=%s err=%v", status, err)
	}
	if got := h.store(t); got != "0 1 * * * echo keep\n" {
		t.Fatalf("unexpected store after remove: %q", got)
	}

	// Live policy reload to extra_strict: commands allowed by classifier (date) are
	// denied by autonomy.scheduled_changes without constructing a new tool.
	h.auth.setPolicy(t, sp.ProfileExtraStrict)
	dateRaw := json.RawMessage(`{"action":"add","name":"nightly-date","schedule":"0 3 * * *","command":"date"}`)
	status, _, _, _ = dispatchCron(t, h.auth, approve, h.tool, dateRaw)
	if status != "denied" {
		t.Fatalf("expected denied after live policy reload to extra_strict, got %s", status)
	}
	// And unknown commands are refused immediately in Precheck (echo is a
	// classified read since I7c, so it is denied like date above).
	unknownRaw := json.RawMessage(`{"action":"add","name":"nightly-tool","schedule":"0 3 * * *","command":"frobnicate --all"}`)
	status, _, _, _ = dispatchCron(t, h.auth, approve, h.tool, unknownRaw)
	if status != "refused" {
		t.Fatalf("expected refused in Precheck for unknown command under extra_strict, got %s", status)
	}
}

// cronVerifiedRead mirrors the dispatcher's rule for a policy allow: only a
// local read-only tool, a declared read-only call or a dry-run card runs
// without approval.
func cronVerifiedRead(tool Tool, args json.RawMessage, card approval.EffectCard) bool {
	if IsLocalReadOnly(tool) || card.DryRun {
		return true
	}
	rc, ok := tool.(ReadOnlyCall)
	return ok && rc.ReadOnlyCall(args)
}

func TestSystemCronOutcomeAuditWarning(t *testing.T) {
	h := newFakeCronHarness(t, "", false, sp.ProfileReasonable, nil)
	h.auth.failOutcome = true
	raw := json.RawMessage(`{"action":"add","name":"audit-test","schedule":"*/5 * * * *","command":"echo ok"}`)
	broker := &scriptedBroker{t: t, outcomes: []approval.Outcome{approval.Approved}}
	status, _, res, err := dispatchCron(t, h.auth, broker, h.tool, raw)
	if status != "ok" || res.Failed || err != nil || !strings.Contains(res.Warning, "audit event not recorded") || !strings.Contains(h.store(t), "name=audit-test") {
		t.Fatalf("status=%s res=%+v err=%v", status, res, err)
	}
}
