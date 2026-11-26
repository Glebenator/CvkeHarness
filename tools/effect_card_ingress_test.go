//go:build linux || darwin

package tools

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// Hostile bytes that reach a card through the tools' real inputs (the
// state the engine, systemd or the package manager reports), not by
// overwriting fields after review, must render inert (M7).
const ingressSecret = "s209-ingress-secret-5c1e0d2f"

var ingressHostile = "\x1b[31m\x1b]8;;https://example.com\x1b\\link‮⁧" + ingressSecret

func checkIngressRender(t *testing.T, card approval.EffectCard) {
	t.Helper()
	if len(card.Changes) == 0 || len(card.Effects) == 0 || card.Undo == "" || approval.SalientTarget(card) == "" {
		t.Fatalf("incomplete card %+v", card)
	}
	render := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 92})
	for _, forbidden := range []string{ingressSecret, "https://example.com"} {
		if strings.Contains(render, forbidden) {
			t.Fatalf("hostile input escaped into the card: %q\n%s", forbidden, render)
		}
	}
	for _, r := range render {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
			t.Fatalf("rendered control or format rune U+%04X\n%s", r, render)
		}
	}
}

func TestTypedEffectCardsRealIngress(t *testing.T) {
	if !secrets.RegisterLiteral(ingressSecret) {
		t.Fatal("could not register the synthetic secret")
	}
	t.Run("compose state from docker ps", func(t *testing.T) {
		f := newComposeFake(t)
		state, _ := json.Marshal(ingressHostile)
		f.write(filepath.Join(f.bin, "ps-hostile.json"), `{"ID":"c0ffee00web1","Service":"web","Image":"nginx:1.27","State":`+string(state)+`}`+"\n")
		f.rule("0|compose * ps --all --format json|0|ps-hostile.json|")
		card := reviewCard(t, t.Context(), f.tool(ComposeAllowlist{}), f.args(`"action":"restart","services":["web"]`))
		if !strings.Contains(card.Changes[0].Before, "link") {
			t.Fatalf("the engine's state did not reach the card: %+v", card.Changes)
		}
		checkIngressRender(t, card)
	})
	t.Run("service state from systemctl show", func(t *testing.T) {
		bin := realTempDir(t)
		writeFakeBin(t, bin, "systemctl", `printf 'Id=nginx.service\nNames=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=%s\nResult=%s\nUnitFileState=enabled\n' "$H" "$H"`)
		tool := newManageTool(t, ServiceManageConfig{GOOS: "linux", TrustedPath: []string{bin}})
		tool.geteuid = func() int { return 0 }
		t.Setenv("H", ingressHostile)
		card := reviewCard(t, t.Context(), tool, json.RawMessage(`{"action":"reload","unit":"nginx.service"}`))
		checkIngressRender(t, card)
		// A hostile canonical name is refused, not shown as the subject.
		writeFakeBin(t, bin, "systemctl", `printf 'Id=%s\nNames=nginx.service\nLoadState=loaded\nActiveState=active\n' "$H"`)
		if _, err := tool.Review(t.Context(), json.RawMessage(`{"action":"reload","unit":"nginx.service"}`)); err == nil {
			t.Fatal("a hostile unit Id was accepted")
		}
	})
	t.Run("package manager output", func(t *testing.T) {
		f := packageFakes(t, "linux")
		f.binary(t, "apt-get", fakePackageOutput("1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst nginx [1.0] (1.1"+ingressHostile+" Debian:13/stable [arm64])\nConf nginx (1.1 Debian:13/stable [arm64])\n"))
		f.binary(t, "dpkg-query", "exit 0")
		_, err := f.tool.Review(t.Context(), json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`))
		if err == nil || strings.Contains(err.Error(), ingressSecret) || strings.ContainsRune(err.Error(), 0x1b) {
			t.Fatalf("hostile dry run = %v", err)
		}
	})
}

// Every mutating action of the three tools produces a complete card that
// renders inert.
func TestTypedEffectCardsEveryMutatingAction(t *testing.T) {
	for _, args := range []string{`"action":"up"`, `"action":"up","services":["db"],"rollback_stateful":true`,
		`"action":"restart","services":["web"]`, `"action":"stop"`} {
		t.Run("compose "+args, func(t *testing.T) {
			f := newComposeFake(t)
			checkIngressRender(t, reviewCard(t, t.Context(), f.tool(ComposeAllowlist{}), f.args(args)))
		})
	}
	for _, c := range []struct{ fixture, args string }{
		{"apt-install.txt", `{"action":"install","packages":["jq"]}`},
		{"apt-single.txt", `{"action":"upgrade","packages":["nginx"]}`},
		{"apt-upgrade.txt", `{"action":"upgrade","all":true}`},
		{"apt-remove.txt", `{"action":"remove","packages":["nginx"]}`},
	} {
		t.Run("package "+c.args, func(t *testing.T) {
			f := packageFakes(t, "linux")
			f.apt(t, c.fixture)
			checkIngressRender(t, reviewCard(t, t.Context(), f.tool, json.RawMessage(c.args)))
		})
	}
	for _, action := range []string{"restart", "reload", "start", "stop", "enable", "disable", "daemon-reload"} {
		t.Run("service "+action, func(t *testing.T) {
			bin := realTempDir(t)
			makeStatefulSystemctl(t, bin, filepath.Join(t.TempDir(), "calls"), filepath.Join(t.TempDir(), "state"), "")
			tool := newManageTool(t, ServiceManageConfig{GOOS: "linux", TrustedPath: []string{bin}})
			tool.geteuid = func() int { return 0 }
			raw := `{"action":"` + action + `","unit":"nginx.service"}`
			if action == "daemon-reload" {
				raw = `{"action":"daemon-reload"}`
			}
			checkIngressRender(t, reviewCard(t, t.Context(), tool, json.RawMessage(raw)))
		})
	}
}
