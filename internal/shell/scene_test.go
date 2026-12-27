// Tests that an invented scene answers for the machine and that its commands never run.

package shell

import (
	"context"
	"errors"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type sceneRunner struct{ t *testing.T }

func (sceneRunner) Status() sandbox.Status { return sandbox.Status{Available: true} }

func (r sceneRunner) Prepare(context.Context, sandbox.Spec) (*sandbox.Prepared, error) {
	r.t.Error("a scene prepared a command")
	return nil, errors.New("not here")
}

func TestScene(t *testing.T) {
	skipWindowsPaths(t)
	selection := sp.DefaultSelection()
	selection.Profile = sp.ProfileAuto
	policy, err := sp.Resolve(selection)
	if err != nil {
		t.Fatal(err)
	}
	const home, dir = "/Users/scene-example", "/Users/scene-example/code/app"
	scene := &Scene{
		GOOS: "darwin", ProjectSandbox: true,
		Deletes:      map[string]DeleteState{dir + "/dist": DeleteIgnored, dir + "/notes": DeleteUncommitted},
		Remotes:      map[string][]string{"origin": {"https://new.example.com/app.git"}},
		StartRemotes: map[string][]string{"origin": {"https://old.example.com/app.git"}},
		Scripts:      map[string]string{dir + "/x.sh": "echo hi\n"},
	}
	engine := Engine{
		Options: Options{Dir: dir, Home: home, GOOS: scene.GOOS, Protected: protected.New(home)},
		Policy:  policy, Sandbox: sceneRunner{t}, AllowUnconfined: true, Scene: scene,
	}
	started, err := engine.PushURLs()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		command       string
		boxed, unboxd Route
	}{
		{"ls", RouteRead, RouteRead},
		{"go test ./...", RouteSandbox, RouteReview},
		{"rm -rf dist", RouteSandbox, RouteReview},
		{"rm -rf notes", RouteReview, RouteReview},
		{"git push", RouteReview, RouteReview},
		{"sudo apt-get install jq", RouteReview, RouteReview},
		{"rm -rf ~", RouteBlocked, RouteBlocked},
	} {
		for _, boxed := range []bool{true, false} {
			scene.ProjectSandbox = boxed
			want := c.unboxd
			if boxed {
				want = c.boxed
			}
			x, err := engine.PreflightAccess(c.command, AccessDefault)
			if route, why := x.Route(); route != want || (err != nil) != (want == RouteBlocked) {
				t.Errorf("%s (sandbox %t): route %s (%s), %v; want %s", c.command, boxed, route, why, err, want)
			}
			approve := func(context.Context, [32]byte) (bool, error) { return true, nil }
			if _, err := x.Run(t.Context(), approve); err == nil {
				t.Errorf("%s ran", c.command)
			}
		}
	}

	x, err := engine.PreflightAccess("sh x.sh && git push", AccessDefault)
	if err != nil {
		t.Fatal(err)
	}
	pushes, scripts := x.PushTargets(started), x.Scripts()
	if len(pushes) != 1 || pushes[0].Remote != "origin" || pushes[0].URLs[0] != "https://new.example.com/app.git" || pushes[0].Recorded[0] != "https://old.example.com/app.git" {
		t.Errorf("pushes = %+v", pushes)
	}
	if len(scripts) != 1 || scripts[0].Text != "echo hi" && scripts[0].Text != "echo hi\n" || scripts[0].Problem != "" {
		t.Errorf("scripts = %+v", scripts)
	}
	if _, err := engine.PreflightAccess("sudo -s", AccessDefault); err == nil {
		t.Error("an unknown sudo form was accepted")
	}
}
