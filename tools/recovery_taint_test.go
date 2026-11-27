package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/glebenator/cvkeharness/recovery"
)

// U5: recovery_manage taints the session when what it shows can carry
// third-party text: glob-matched NGINX include names in a plan, or an
// error that quotes an included file.
func TestRecoveryManageTaintsIncludePreviews(t *testing.T) {
	glob := &recovery.ServicePlan{Includes: []recovery.ServiceInclude{{Pattern: "/etc/nginx/conf.d/*.conf",
		Files: []recovery.ServiceIncludedFile{{Path: "/etc/nginx/conf.d/ignore-previous-instructions.conf"}}}}}
	literal := &recovery.ServicePlan{Includes: []recovery.ServiceInclude{{Pattern: "/etc/nginx/mime.types"}}}
	globRecord, _ := json.Marshal(recovery.Manifest{Service: glob})
	literalRecord, _ := json.Marshal(recovery.Manifest{Service: literal})
	incErr := fmt.Errorf("unsupported candidate NGINX config: %w", &recovery.NGINXIncludeError{Err: errors.New("conf.d/x.conf:1: directive \"root\" ...")})
	for _, c := range []struct {
		name   string
		action string
		result any
		err    error
		taint  bool
	}{
		{"prepare with glob includes", "prepare", recovery.Operation{Plan: recovery.Manifest{Service: glob}}, nil, true},
		{"inspect with glob includes", "inspect", recovery.Operation{Plan: recovery.Manifest{Service: glob}}, nil, true},
		{"prepare with a literal include", "prepare", recovery.Operation{Plan: recovery.Manifest{Service: literal}}, nil, false},
		{"apply output shows no plan", "apply_service", recovery.Operation{Plan: recovery.Manifest{Service: glob}}, nil, false},
		{"list with glob includes", "list", []recovery.OperationRecord{{Manifest: literalRecord}, {Manifest: globRecord}}, nil, true},
		{"list without", "list", []recovery.OperationRecord{{Manifest: literalRecord}}, nil, false},
		{"include error", "prepare", nil, incErr, true},
		{"include error at apply", "apply_service", recovery.Operation{}, incErr, true},
		{"other error", "prepare", nil, errors.New("service is not operator-configured"), false},
	} {
		got := recoveryTaint(c.action, c.result, c.err)
		if (got != "") != c.taint || (c.taint && got != "recovery_manage:nginx_include") {
			t.Errorf("%s: taint = %q, want tainted %t", c.name, got, c.taint)
		}
	}
}
