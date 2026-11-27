package scheduler

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/state"
)

var (
	ErrApprovalQueue   = errors.New("approval queue could not be used; inspect jobs runs and retry after checking state")
	ErrExpired         = errors.New("approval expired; use jobs run-now to request a fresh review")
	ErrPolicyChanged   = errors.New("security policy changed; use jobs run-now to request a fresh review")
	errInvalidApproval = errors.New("approval record failed verification; inspect jobs runs and request a fresh review")
)

type Approval struct {
	JobName                           string           `json:"job_name"`
	JobID                             string           `json:"job_id"`
	RunID                             string           `json:"run_id"`
	Request                           approval.Request `json:"request"`
	policy, cardMAC, requestMAC, body string
	expires                           int64
	grantID, grantMAC                 string
	grantUntil                        int64
}

// PolicyHash is the security policy hash the card was reviewed under. Decide
// refuses an approval when the current policy hash differs, so a caller can
// flag the drift before asking the operator.
func (a Approval) PolicyHash() string { return a.policy }

const approvalColumns = `j.name,j.id,r.id,a.id,a.request,a.expires_at,a.policy_hash,a.card_mac,a.request_mac,
	coalesce(a.grant_id,''),coalesce(a.grant_until,0),coalesce(a.grant_mac,'')`
const approvalJoin = ` FROM scheduler_approvals a JOIN scheduler_runs r ON r.id=a.run_id AND r.approval_id=a.id
	JOIN scheduler_jobs j ON j.id=r.job_id `

func scanApproval(row scanner) (Approval, error) {
	var a Approval
	var id string
	err := row.Scan(&a.JobName, &a.JobID, &a.RunID, &id, &a.body, &a.expires, &a.policy, &a.cardMAC, &a.requestMAC,
		&a.grantID, &a.grantUntil, &a.grantMAC)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal([]byte(a.body), &a.Request); err != nil {
		return a, errInvalidApproval
	}
	if a.Request.ID != id || a.Request.ExpiresAt.UnixNano() != a.expires {
		return a, errInvalidApproval
	}
	return a, nil
}

// Pending returns the currently answerable cards. Review verifies a card
// before it is used for an operator decision.
func (s *Store) Pending(ctx context.Context) ([]Approval, error) {
	rows, err := s.db.Query(ctx, `SELECT `+approvalColumns+approvalJoin+
		`WHERE a.state='pending' AND r.status='waiting_approval' AND a.expires_at>? ORDER BY a.expires_at,a.id`,
		s.now().UnixNano())
	return collect(rows, err, scanApproval)
}

func (s *Store) Review(ctx context.Context, id string, auth authority.Authority) (Approval, error) {
	a, err := scanApproval(s.db.QueryRow(ctx, `SELECT `+approvalColumns+approvalJoin+
		`WHERE a.id=? AND a.state='pending' AND r.status='waiting_approval'`, id))
	if err != nil {
		return a, err
	}
	return a, a.verify(ctx, auth)
}

func (a Approval) fields() [][]byte {
	return fields(a.Request.ID, a.JobID, a.RunID, a.policy, a.cardMAC, strconv.FormatInt(a.expires, 10), a.body)
}

func (a Approval) grantFields() [][]byte {
	return fields(a.requestMAC, a.grantID, strconv.FormatInt(a.grantUntil, 10))
}

func fields(values ...string) [][]byte {
	out := make([][]byte, 0, len(values))
	for _, value := range values {
		out = append(out, []byte(value))
	}
	return out
}

const requestDomain = "scheduler.approval.request/v1"
const receiptDomain = "scheduler.approval.receipt/v1"
const cardDomain = "scheduler.approval.card/v1"

func sign(ctx context.Context, auth authority.Authority, domain string, values [][]byte) (string, error) {
	mac, err := auth.RecordMAC(ctx, domain, values)
	return hex.EncodeToString(mac), err
}

func verify(ctx context.Context, auth authority.Authority, domain string, values [][]byte, signature string) error {
	raw, err := hex.DecodeString(signature)
	if err != nil {
		return errInvalidApproval
	}
	ok, err := auth.VerifyRecordMAC(ctx, domain, values, raw)
	if err != nil {
		return err
	}
	if !ok {
		return errInvalidApproval
	}
	return nil
}

func (a Approval) verify(ctx context.Context, auth authority.Authority) error {
	return verify(ctx, auth, requestDomain, a.fields(), a.requestMAC)
}

func cardFields(card approval.EffectCard) ([][]byte, error) {
	// Taint provenance matters; the time it was observed changes on replay.
	card.Taint = append([]approval.TaintSource(nil), card.Taint...)
	for i := range card.Taint {
		card.Taint[i].At = time.Time{}
	}
	data, err := json.Marshal(card)
	return [][]byte{data}, err
}

// Decide records an operator's decision against the exact card returned by
// Review. A valid approval mints and re-queues in the same transaction.
func (s *Store) Decide(ctx context.Context, review Approval, decision approval.Decision, auth authority.Authority) error {
	if decision.Outcome != approval.Approved && decision.Outcome != approval.Rejected {
		return errors.New("provide an operator approval or rejection; the request is still pending")
	}
	if err := review.verify(ctx, auth); err != nil {
		return err
	}
	// The caller may have reloaded policy since presenting the card.
	now := s.now()
	var decisionErr error
	if !now.Before(time.Unix(0, review.expires)) {
		decisionErr = ErrExpired
	}
	if decisionErr == nil && decision.Outcome == approval.Approved && auth.Policy().Hash != review.policy {
		decisionErr = ErrPolicyChanged
	}
	var grant authority.Grant
	var mint state.Step
	var receipt string
	if decisionErr == nil && decision.Outcome == approval.Approved {
		var req approval.Request
		if err := json.Unmarshal([]byte(review.body), &req); err != nil {
			return err
		}
		if decision.Tier < max(approval.Tier1, approval.EffectiveTier(req.Card)) {
			return errors.New("approval requires the confirmation tier shown on the card")
		}
		var err error
		expires := now.Add(authority.MaxGrantTTL)
		if req.ExpiresAt.Before(expires) {
			expires = req.ExpiresAt
		}
		grant, mint, err = authority.PrepareDeferredGrant(ctx, auth, req.GrantDigest, review.policy, expires)
		if err != nil {
			return err
		}
		review.grantID, review.grantUntil = grant.ID, grant.ExpiresAt.UnixNano()
		receipt, err = sign(ctx, auth, receiptDomain, review.grantFields())
		if err != nil {
			return err
		}
	}
	audit := authority.AuditEvent{Kind: authority.AuditApprovalDecided, ActionKind: review.Request.Card.Action,
		Target: review.Request.Card.Target.Host, Decision: string(decision.Outcome), Tier: decision.Tier.String(),
		Channel: decision.Channel, GrantID: grant.ID}
	if decisionErr == nil {
		// Fail closed on an audit error before the transaction can authorize work.
		if err := auth.Audit(ctx, audit); err != nil {
			return fmt.Errorf("record approval decision: %w", err)
		}
	}
	err := s.db.InTx(ctx, func(tx *state.Tx) error {
		current, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalColumns+approvalJoin+
			`WHERE a.id=? AND a.state='pending' AND r.status='waiting_approval'`, review.Request.ID))
		if err != nil {
			return err
		}
		if current.requestMAC != review.requestMAC {
			return errInvalidApproval
		}
		if err := current.verify(ctx, auth); err != nil {
			return err
		}
		now := s.now().UnixNano()
		if now >= current.expires {
			decisionErr = ErrExpired
		}
		switch {
		case errors.Is(decisionErr, ErrExpired):
			return finishApproval(ctx, tx, current, now, "expired", CodeExpired, "Approval expired. Use jobs run-now to request a fresh review.")
		case errors.Is(decisionErr, ErrPolicyChanged):
			return finishApproval(ctx, tx, current, now, "invalid", CodePolicy, "Security policy changed. Use jobs run-now to request a fresh review.")
		case decision.Outcome == approval.Rejected:
			return finishApproval(ctx, tx, current, now, "rejected", CodeRejected, "Operator rejected the action.")
		}
		if err := mint(ctx, tx); err != nil {
			return err
		}
		if err := one(tx.Exec(ctx, `UPDATE scheduler_approvals SET state='approved',grant_id=?,grant_until=?,grant_mac=?
			WHERE id=? AND state='pending'`, grant.ID, grant.ExpiresAt.UnixNano(), receipt, current.Request.ID)); err != nil {
			return err
		}
		return one(tx.Exec(ctx, `UPDATE scheduler_runs SET status='queued',ended_at=NULL,summary='Approved; queued for replay.'
			WHERE id=? AND status='waiting_approval'`, current.RunID))
	})
	if err != nil {
		return err
	}
	if decisionErr == nil && grant.ID != "" {
		audit.Kind = authority.AuditGrantMinted
		return auth.Audit(ctx, audit)
	}
	return decisionErr
}

func finishApproval(ctx context.Context, tx *state.Tx, a Approval, now int64, status string, code ErrorCode, summary string) error {
	if err := one(tx.Exec(ctx, `UPDATE scheduler_approvals SET state=? WHERE id=? AND state='pending'`,
		status, a.Request.ID)); err != nil {
		return err
	}
	runStatus := Cancelled
	if code == CodeRejected {
		runStatus = CompletedWithRefusals
	}
	return one(tx.Exec(ctx, `UPDATE scheduler_runs SET status=?,ended_at=?,summary=?,error_code=?
		WHERE id=? AND status='waiting_approval'`, runStatus, now, summary, code, a.RunID))
}

func expireApprovals(ctx context.Context, tx *state.Tx, now int64) error {
	if _, err := tx.Exec(ctx, `UPDATE scheduler_runs SET status='cancelled',ended_at=?,error_code='approval_expired',
		summary='Approval expired. Use jobs run-now to request a fresh review.' WHERE status='waiting_approval'
		AND approval_id IN (SELECT id FROM scheduler_approvals WHERE state='pending' AND expires_at<=?)`, now, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE scheduler_approvals SET state='expired' WHERE state='pending' AND expires_at<=?
		AND id IN (SELECT approval_id FROM scheduler_runs WHERE status='cancelled')`, now)
	return err
}

// runAuthority isolates queued grants from interactive sessions and other
// jobs. It binds an otherwise normal scope to one run and leaves all policy
// decisions and single-use consumption at the authority boundary.
type runAuthority struct {
	authority.Authority
	broker *QueueBroker
}

func (a runAuthority) bind(scope authority.GrantScope) authority.GrantScope {
	scope.AnalyzerVersion = "scheduler/v1/" + a.broker.claim.RunID + "/" + scope.AnalyzerVersion
	return scope
}
func (a runAuthority) ScopeDigest(ctx context.Context, scope authority.GrantScope) (string, error) {
	return a.Authority.ScopeDigest(ctx, a.bind(scope))
}
func (a runAuthority) ConsumeGrant(ctx context.Context, scope authority.GrantScope) (bool, error) {
	a.broker.mu.Lock()
	id := a.broker.selected
	a.broker.selected = ""
	a.broker.mu.Unlock()
	if id == "" {
		return false, nil
	}
	var live bool
	b := a.broker
	err := b.store.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scheduler_jobs j
		JOIN scheduler_runs r ON r.job_id=j.id JOIN scheduler_approvals a ON a.run_id=r.id
		WHERE j.id=? AND j.claimed_by=? AND j.lease_until>? AND r.id=? AND r.status='running'
		AND a.grant_id=? AND a.state='approved')`, b.claim.Job.ID, b.claim.owner, b.store.now().UnixNano(), b.claim.RunID, id).Scan(&live)
	if err != nil || !live {
		return false, err
	}
	return authority.ConsumeDeferredGrant(ctx, a.Authority, a.bind(scope), id)
}
func (a runAuthority) RevokeGrant(ctx context.Context, id string) error {
	a.broker.mu.Lock()
	if a.broker.selected == id {
		a.broker.selected = ""
	}
	a.broker.mu.Unlock()
	return a.Authority.RevokeGrant(ctx, id)
}
func (a runAuthority) MintGrant(context.Context, authority.GrantScope, time.Duration) (authority.Grant, error) {
	return authority.Grant{}, errors.New("scheduled grants require a queued operator decision")
}

// QueueBroker durably defers approvals and recognizes stored
// approvals on replay. Allocate one per execution, through NewBroker.
type QueueBroker struct {
	store    *Store
	claim    Claim
	auth     authority.Authority
	mu       sync.Mutex
	limit    int
	selected string
}

// NewBroker returns the broker and the run-bound Authority to use for both
// the agent and its tools.
const DefaultApprovalsPerRun = 5

func (s *Store) NewBroker(c Claim, auth authority.Authority) (*QueueBroker, authority.Authority) {
	return s.NewBrokerWithLimit(c, auth, DefaultApprovalsPerRun)
}

// NewBrokerWithLimit sets the maximum number of granted approvals for a run.
func (s *Store) NewBrokerWithLimit(c Claim, auth authority.Authority, limit int) (*QueueBroker, authority.Authority) {
	if limit <= 0 {
		limit = DefaultApprovalsPerRun
	}
	b := &QueueBroker{store: s, claim: c, auth: auth, limit: limit}
	return b, runAuthority{Authority: auth, broker: b}
}

func (b *QueueBroker) Decide(ctx context.Context, req approval.Request) (approval.Decision, error) {
	dec := approval.Decision{Channel: "queue", Tier: max(approval.Tier1, approval.EffectiveTier(req.Card))}
	if req.ID == "" || req.GrantDigest == "" || !b.store.now().Before(req.ExpiresAt) {
		return dec, ErrApprovalQueue
	}
	a := Approval{JobID: b.claim.Job.ID, RunID: b.claim.RunID, Request: req,
		policy: b.auth.Policy().Hash, expires: req.ExpiresAt.UnixNano()}
	values, err := cardFields(req.Card)
	if err != nil {
		return dec, err
	}
	a.cardMAC, err = sign(ctx, b.auth, cardDomain, values)
	if err != nil {
		return dec, err
	}
	a.body, err = maskedRequest(req, dec.Tier)
	if err != nil {
		return dec, err
	}
	a.requestMAC, err = sign(ctx, b.auth, requestDomain, a.fields())
	if err != nil {
		return dec, err
	}
	err = b.store.db.InTx(ctx, func(tx *state.Tx) error {
		var approved int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM scheduler_approvals WHERE run_id=? AND state='approved'`, b.claim.RunID).Scan(&approved); err != nil {
			return err
		}
		if approved >= b.limit {
			return runRefusal{CodeApprovalLimit, "Run reached its operator approval limit. Inspect prior actions before using jobs run-now."}
		}
		return leaseResult(tx.Exec(ctx, `INSERT INTO scheduler_approvals(id,run_id,request,expires_at,policy_hash,card_mac,request_mac)
			SELECT ?,?,?,?,?,?,? FROM scheduler_jobs WHERE id=? AND claimed_by=? AND lease_until>?`,
			req.ID, b.claim.RunID, a.body, a.expires, a.policy, a.cardMAC, a.requestMAC, b.claim.Job.ID, b.claim.owner, b.store.now().UnixNano()))
	})
	if err == nil {
		dec.Outcome = approval.Deferred
	}
	return dec, err
}

func maskedRequest(req approval.Request, tier approval.Tier) (string, error) {
	req.Card.Tier = tier
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		return "", err
	}
	raw, err = json.Marshal(maskValue(wire))
	if len(raw) > 128<<10 {
		return "", errors.New("approval card exceeds the queue size limit")
	}
	return string(raw), err
}

func maskValue(v any) any {
	switch v := v.(type) {
	case string:
		return secrets.Mask(termui.Sanitize(secrets.Mask(v)))
	case []any:
		for i, item := range v {
			v[i] = maskValue(item)
		}
	case map[string]any:
		for k, item := range v {
			v[k] = maskValue(item)
		}
	}
	return v
}

// Resume is the agent's opt-in lookup for an already-minted grant.
func (b *QueueBroker) Resume(ctx context.Context, req approval.Request) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.selected = ""
	values, err := cardFields(req.Card)
	if err != nil {
		return "", err
	}
	cardMAC, err := sign(ctx, b.auth, cardDomain, values)
	if err != nil {
		return "", err
	}
	a, err := scanApproval(b.store.db.QueryRow(ctx, `SELECT `+approvalColumns+`
		FROM scheduler_approvals a JOIN scheduler_runs r ON r.id=a.run_id JOIN scheduler_jobs j ON j.id=r.job_id
		WHERE r.id=? AND j.id=? AND j.claimed_by=? AND j.lease_until>? AND r.status='running'
		AND a.state='approved' AND a.grant_until>? AND a.policy_hash=? AND a.card_mac=?
		AND json_extract(a.request,'$.grant_digest')=?
		AND NOT EXISTS (SELECT 1 FROM scheduler_actions x WHERE x.grant_id=a.grant_id)
		ORDER BY a.grant_until DESC LIMIT 1`, b.claim.RunID, b.claim.Job.ID, b.claim.owner, b.store.now().UnixNano(),
		b.store.now().UnixNano(), b.auth.Policy().Hash, cardMAC, req.GrantDigest))
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := a.verify(ctx, b.auth); err != nil {
		return "", err
	}
	if err := verify(ctx, b.auth, receiptDomain, a.grantFields(), a.grantMAC); err != nil {
		return "", err
	}
	b.selected = a.grantID
	return b.selected, nil
}
