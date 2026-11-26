package recovery

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// remotePlans writes an original file next to each target's fixture file
// and returns plans replacing it.
func remotePlans(t *testing.T, f *fleetFixture, name, content string) ([]FleetPrepareRequest, []string) {
	t.Helper()
	var reqs []FleetPrepareRequest
	var paths []string
	for i, p := range f.paths {
		path := filepath.Join(filepath.Dir(p), name)
		put(t, path, "original")
		reqs = append(reqs, FleetPrepareRequest{Host: f.controller.fleet.Hosts[i].Name, Changes: []Change{{Action: "replace", Path: path, Content: content}}})
		paths = append(paths, path)
	}
	return reqs, paths
}

func TestFleetRemotePrepareBindsTargetPreparedPlans(t *testing.T) {
	f := makeFleet(t, 2)
	ctx := context.Background()
	reqs, paths := remotePlans(t, f, "remote.conf", "remote change")
	b, err := f.controller.PrepareRemoteBatch(ctx, reqs, FleetRollout{})
	if err != nil || b.Status != Ready || len(b.Plan.Entries) != 2 {
		t.Fatalf("%+v %v", b, err)
	}
	for i, en := range b.Plan.Entries {
		if en.Operation.Target != f.targets[i].target || en.Operation.Plan.Entries[0].Path != paths[i] || en.Operation.Plan.Entries[0].After.SHA256 != sum([]byte("remote change")) {
			t.Fatalf("entry %d is not the reviewed plan: %+v", i, en.Operation.Plan.Entries)
		}
		if _, err := f.targets[i].Inspect(ctx, en.Operation.ID); err != nil {
			t.Fatalf("target %d did not journal its own operation: %v", i, err)
		}
	}
	if b, err = f.controller.ApplyBatch(ctx, b.ID, b.Digest); err != nil || b.Status != Committed {
		t.Fatalf("apply %s %v", b.Status, err)
	}
	content(t, paths[0], "remote change")
	content(t, paths[1], "remote change")
}

// The target, not the controller, decides what may be prepared, and its
// refusal is a typed status; the explanation is only a display note.
func TestFleetRemotePrepareTargetRulesAndRefusal(t *testing.T) {
	f := makeFleet(t, 1)
	ctx := context.Background()
	outside := filepath.Join(t.TempDir(), "outside.conf")
	put(t, outside, "original")
	for _, path := range []string{outside, filepath.Join(filepath.Dir(f.paths[0]), ".ssh", "authorized_keys")} {
		b, err := f.controller.PrepareRemoteBatch(ctx, []FleetPrepareRequest{{Host: "host0", Changes: []Change{{Action: "replace", Path: path, Content: "x"}}}}, FleetRollout{})
		if err == nil || !strings.Contains(err.Error(), CodePrepareRefused) || b.ID != "" {
			t.Fatalf("%s: target refusal not typed: %v", path, err)
		}
		if len(b.Remote) != 1 || b.Remote[0].Problem == "" || strings.Contains(err.Error(), b.Remote[0].Problem) {
			t.Fatalf("%s: refusal explanation must be a display note only: %v %+v", path, err, b.Remote)
		}
	}
	if _, err := f.controller.PrepareRemoteBatch(ctx, []FleetPrepareRequest{{Host: "unknown", Changes: []Change{{Action: "replace", Path: f.paths[0], Content: "x"}}}}, FleetRollout{}); err == nil {
		t.Fatal("unenrolled host prepared")
	}
	for _, bad := range [][]FleetPrepareRequest{
		nil,
		{{Host: "host0"}},
		{{Host: "host0", Changes: []Change{{Action: "chmod", Path: f.paths[0]}}}},
		{{Host: "host0", Changes: []Change{{Action: "replace", Path: "relative"}}}},
		{{Host: "host0", Changes: []Change{{Action: "replace", Path: f.paths[0]}, {Action: "delete", Path: f.paths[0]}}}},
		{{Host: "host0", Changes: []Change{{Action: "replace", Path: f.paths[0], Content: strings.Repeat("x", FleetMaxPayload)}}}},
		{{Host: "host0", Changes: []Change{{Action: "replace", Path: f.paths[0]}}}, {Host: "host0", Changes: []Change{{Action: "replace", Path: f.paths[0]}}}},
	} {
		if err := CheckFleetPrepare(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// A target that answers with anything but exactly the reviewed plan (or a
// digest that does not verify) is never recorded as prepared.
func TestFleetRemotePrepareVerifiesReviewedPlan(t *testing.T) {
	for name, tamper := range map[string]func(*Operation){
		"content":  func(op *Operation) { op.Plan.Entries[0].After.SHA256 = sum([]byte("something else")) },
		"path":     func(op *Operation) { op.Plan.Entries[0].Path += ".other" },
		"digest":   func(op *Operation) { op.Digest = strings.Repeat("0", 64) },
		"identity": func(op *Operation) { op.Target = strings.Repeat("1", 64) },
		"status":   func(op *Operation) { op.Status = Committed },
	} {
		t.Run(name, func(t *testing.T) {
			f := makeFleet(t, 1)
			call := f.controller.fleetCall
			f.controller.fleetCall = func(ctx context.Context, h FleetHostPlan, c FleetCommand, payload []byte) (FleetResponse, error) {
				r, err := call(ctx, h, c, payload)
				if c.Verb == FleetPrepare && r.Operation != nil {
					tamper(r.Operation)
					if name != "digest" && name != "status" {
						r.Operation.Digest = planDigest(r.Operation.Target, r.Operation.Policy, r.Operation.Plan)
					}
				}
				return r, err
			}
			reqs, _ := remotePlans(t, f, "tamper.conf", "reviewed")
			if b, err := f.controller.PrepareRemoteBatch(context.Background(), reqs, FleetRollout{}); err == nil || b.ID != "" {
				t.Fatalf("tampered prepare recorded: %+v %v", b, err)
			}
			if list, _ := f.controller.ListBatches(context.Background()); len(list) != 0 {
				t.Fatal("batch saved")
			}
		})
	}
}

func TestFleetDiagnosticsAreTypedAndBounded(t *testing.T) {
	f := makeFleet(t, 1)
	ctx := context.Background()
	d, err := f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagFingerprint, Path: f.paths[0]})
	if err != nil || d.Status != FleetOK || d.File == nil || !d.File.Exists || d.File.SHA256 != sum([]byte("original")) || d.File.Bytes != 8 {
		t.Fatalf("fingerprint %+v %v", d, err)
	}
	missing := filepath.Join(filepath.Dir(f.paths[0]), "missing")
	if d, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagFingerprint, Path: missing}); err != nil || d.File == nil || d.File.Exists {
		t.Fatalf("missing file %+v %v", d, err)
	}
	for _, path := range []string{"/etc/hostname", filepath.Join(filepath.Dir(f.paths[0]), ".ssh", "id_ed25519")} {
		if d, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagFingerprint, Path: path}); err != nil || d.Status != FleetFailed || d.Code != CodeDiagFailed || d.File != nil {
			t.Fatalf("%s outside the target's roots fingerprinted: %+v %v", path, d, err)
		}
	}
	if runtime.GOOS != "linux" {
		d, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagService, Unit: "nginx.service"})
		if err != nil || d.Status != FleetRefused || d.Code != CodeUnsupported {
			t.Fatalf("service diagnostic on a non-systemd target %+v %v", d, err)
		}
	}
	for _, bad := range []FleetCommand{{Verb: FleetDiagService, Unit: "-H"}, {Verb: FleetDiagLogs, Unit: "a", Lines: 201}, {Verb: FleetDiagLogs, Unit: "a"}, {Verb: FleetDiagFingerprint, Path: "../x"}, {Verb: FleetApply}, {Verb: FleetDiagService, Unit: "a", Target: f.targets[0].target}} {
		if _, err = f.controller.FleetDiagnose(ctx, "host0", bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if _, err = f.controller.FleetDiagnose(ctx, "unknown", FleetCommand{Verb: FleetDiagService, Unit: "a"}); err == nil {
		t.Fatal("unenrolled host diagnosed")
	}
}

// The controller re-validates every answer: out-of-protocol states are
// refused and free-form text is masked, stripped and bounded again.
func TestFleetDiagnosticsRevalidateRemoteAnswers(t *testing.T) {
	f := makeFleet(t, 1)
	var answer FleetResponse
	f.controller.fleetCall = func(context.Context, FleetHostPlan, FleetCommand, []byte) (FleetResponse, error) {
		return answer, nil
	}
	ctx := context.Background()
	answer = FleetResponse{Protocol: FleetProtocol, Status: FleetOK, Service: &ServiceDiagnostic{Unit: "web.service", LoadState: "loaded", ActiveState: "totally-fine", SubState: "running"}}
	if _, err := f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagService, Unit: "web.service"}); err == nil {
		t.Fatal("out-of-protocol active state accepted")
	}
	answer.Service.ActiveState = "active"
	if d, err := f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagService, Unit: "web.service"}); err != nil || d.Service.ActiveState != "active" {
		t.Fatalf("%+v %v", d, err)
	}
	answer = FleetResponse{Protocol: FleetProtocol, Status: FleetOK, Logs: &LogDiagnostic{Unit: "web.service", Lines: []string{"\x1b[2Jpassword=hunter2 " + strings.Repeat("x", 4096)}}}
	d, err := f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagLogs, Unit: "web.service", Lines: 1})
	if err != nil || len(d.Logs.Lines) != 1 || len(d.Logs.Lines[0]) > fleetMaxLogLine || strings.ContainsAny(d.Logs.Lines[0], "\x1b") || strings.Contains(d.Logs.Lines[0], "hunter2") {
		t.Fatalf("log line not sanitised: %+v %v", d, err)
	}
	answer.Logs.Lines = []string{"a", "b"}
	if _, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagLogs, Unit: "web.service", Lines: 1}); err == nil {
		t.Fatal("more lines than requested accepted")
	}
	answer = FleetResponse{Protocol: FleetProtocol, Status: "ok-ish"}
	if _, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagService, Unit: "web.service"}); err == nil {
		t.Fatal("status outside the protocol accepted")
	}
	answer = FleetResponse{Protocol: FleetProtocol, Status: FleetOK, File: &FileDiagnostic{Path: "/other", Exists: true, SHA256: strings.Repeat("a", 64)}}
	if _, err = f.controller.FleetDiagnose(ctx, "host0", FleetCommand{Verb: FleetDiagFingerprint, Path: "/srv/x"}); err == nil {
		t.Fatal("fingerprint of another path accepted")
	}
}

func TestFleetServiceDiagnosticParsing(t *testing.T) {
	d, err := parseServiceShow("nginx.service", []byte("LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nActiveEnterTimestamp=Wed 2026-11-25 10:00:00 UTC\n"))
	if err != nil || d.ActiveState != "active" || d.SubState != "running" || d.Result != "success" || d.SinceUnix != 1795600800 {
		t.Fatalf("%+v %v", d, err)
	}
	if d, err = parseServiceShow("gone.service", []byte("LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=success\nActiveEnterTimestamp=\n")); err != nil || d.LoadState != "not-found" || d.SinceUnix != 0 {
		t.Fatalf("%+v %v", d, err)
	}
	for _, bad := range []string{
		"LoadState=loaded\nActiveState=pwned\nSubState=running\n",
		"LoadState=loaded\nActiveState=active\nActiveState=failed\nSubState=running\n",
		"LoadState=loaded\nActiveState=active\nSubState=running\nEnvironment=SECRET=1\n",
		"LoadState=loaded\nActiveState=active\nSubState=running\nActiveEnterTimestamp=Wed 2026-11-25 10:00:00 CET\n",
		"garbage",
	} {
		if d, err := parseServiceShow("nginx.service", []byte(bad)); err == nil {
			t.Fatalf("accepted %q as %+v", bad, d)
		}
	}
}

// encoding/json keeps the last of two equal keys and matches field names
// case-insensitively, so a duplicate (in any spelling) could make a check
// and the engine read different plans. The target refuses the payload.
func TestFleetServePrepareRefusesDuplicateKeys(t *testing.T) {
	f := makeFleet(t, 1)
	e := f.targets[0]
	path := f.paths[0]
	for _, payload := range []string{
		`{"changes":[{"action":"replace","path":"` + path + `","content":"a","content":"b"}]}`,
		`{"changes":[{"action":"replace","path":"` + path + `","Path":"/etc/passwd","content":"a"}]}`,
		`{"changes":[],"changes":[{"action":"replace","path":"` + path + `","content":"a"}]}`,
		`{"changes":[{"action":"replace","path":"` + path + `","content":"a"}],"CHANGES":[]}`,
	} {
		r := e.ServeFleet(context.Background(), FleetCommand{Verb: FleetPrepare, Target: e.target}, strings.NewReader(payload), nil)
		if r.Status != FleetRefused || r.Code != CodeBadPayload || r.Operation != nil {
			t.Errorf("%s: %+v", payload, r)
		}
	}
	ops, err := e.List(context.Background())
	if err != nil || len(ops) != 1 { // the fixture's own prepared operation
		t.Fatalf("a duplicate-key payload was prepared: %d %v", len(ops), err)
	}
}

func TestDecodeStrict(t *testing.T) {
	type inner struct{ A, B, K string }
	var v struct {
		X inner   `json:"x"`
		L []inner `json:"l"`
	}
	for _, ok := range []string{`{"x":{"A":"1","B":"2"},"l":[{"A":"1"},{"A":"2"}]}`, ` {"x":{}} `} {
		if err := DecodeStrict([]byte(ok), &v); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"x":{"A":"1","a":"2"}}`, `{"x":{},"X":{}}`, `{"l":[{"A":"1","A":"2"}]}`, `{"x":{}} {}`, `{"y":1}`, `{"x":{"K":"1","K":"2"}}`} {
		if err := DecodeStrict([]byte(bad), &v); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// systemd grows sub-states and results; an unknown but well-formed one is
// shown (flagged), while the load and active states the health gate reads
// stay a closed set.
func TestFleetServiceDiagnosticUnknownSubStates(t *testing.T) {
	d, err := parseServiceShow("app.service", []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead-resources-pinned\nResult=success\n"))
	if err != nil || d.SubState != "dead-resources-pinned" || len(d.Unrecognized) != 0 {
		t.Fatalf("known upstream sub-state: %+v %v", d, err)
	}
	d, err = parseServiceShow("app.service", []byte("LoadState=loaded\nActiveState=active\nSubState=future-state\nResult=new-result\n"))
	if err != nil || d.SubState != "future-state" || d.Result != "new-result" || strings.Join(d.Unrecognized, ",") != "sub_state,result" {
		t.Fatalf("unknown sub-state for display: %+v %v", d, err)
	}
	for _, bad := range []string{
		"LoadState=loaded\nActiveState=active\nSubState=Running Now\n",
		"LoadState=loaded\nActiveState=active\nSubState=" + strings.Repeat("a", 65) + "\n",
		"LoadState=loaded\nActiveState=active\nSubState=\x1b[31m\n",
		"LoadState=weird\nActiveState=active\nSubState=running\n",
	} {
		if d, err := parseServiceShow("app.service", []byte(bad)); err == nil {
			t.Fatalf("accepted %q as %+v", bad, d)
		}
	}
}

// The journal is read as structured records: a multi-line message is one
// entry, so continuations cannot use up the requested count.
func TestFleetJournalRecords(t *testing.T) {
	out := strings.Join([]string{
		`{"__REALTIME_TIMESTAMP":"1795600800000000","SYSLOG_IDENTIFIER":"app","_PID":"42","MESSAGE":"panic: boom\n\tgoroutine 1\n\tmain.main()"}`,
		`{"__REALTIME_TIMESTAMP":"1795600801000000","SYSLOG_IDENTIFIER":"app","_PID":"42","MESSAGE":[104,105,27,91,51,49,109]}`,
		`{"__REALTIME_TIMESTAMP":"1795600802000000","MESSAGE":null}`,
		`{"__REALTIME_TIMESTAMP":"1795600803000000","SYSLOG_IDENTIFIER":"app","MESSAGE":"token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"}`,
	}, "\n") + "\n"
	d, err := parseJournal("app.service", []byte(out), 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Lines) != 4 {
		t.Fatalf("%d records: %q", len(d.Lines), d.Lines)
	}
	if !strings.HasPrefix(d.Lines[0], "2026-11-25T10:00:00Z app[42]: panic: boom") || !strings.Contains(d.Lines[0], "goroutine 1") || strings.ContainsAny(d.Lines[0], "\n\t") {
		t.Fatalf("multi-line record %q", d.Lines[0])
	}
	if strings.Contains(d.Lines[1], "\x1b") || !strings.Contains(d.Lines[1], "app[42]: hi") {
		t.Fatalf("binary record %q", d.Lines[1])
	}
	// The newest records are kept when there are more than asked for.
	if d, err = parseJournal("app.service", []byte(out), 1); err != nil || len(d.Lines) != 1 || strings.Contains(d.Lines[0], "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("newest record unmasked or missing: %q %v", d.Lines, err)
	}
	for _, bad := range []string{"not json\n", `{"MESSAGE":"x"}` + "\n", `{"__REALTIME_TIMESTAMP":"x","MESSAGE":"x"}` + "\n"} {
		if _, err := parseJournal("app.service", []byte(bad), 5); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
