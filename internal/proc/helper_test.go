// Provides a re-exec test helper subprocess supporting sleep, fork, pipe, env, and output modes.

package proc

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const helperArg = "__proc_helper"

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperArg {
		syscall.Exit(helper(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

const testDeadline = 10 * time.Minute

func helperCmd(ctx context.Context, t testing.TB, mode string, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := exec.CommandContext(ctx, self, append([]string{helperArg, mode}, args...)...)
	c.Env = minimalEnv()
	return c
}

func minimalEnv() []string {
	env := []string{"PATH=" + trustedPathEnv()}
	fixed, _ := fixedVars()
	for _, kv := range fixed {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func helper(mode string, args []string) int {
	self, _ := os.Executable()
	switch mode {
	case "sleep":
		time.Sleep(time.Hour)
	case "fork":
		gc := exec.Command(self, helperArg, "sleep")
		gc.Stdout = os.Stdout
		if err := gc.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		fmt.Println(gc.Process.Pid)
		if len(args) > 0 && args[0] == "exit" {
			return 0
		}
		time.Sleep(time.Hour)
	case "env":
		fmt.Print(strings.Join(os.Environ(), "\n"))
	case "spew":
		n := atoi(args[0])
		chunk := bytes.Repeat([]byte("x"), 4096)
		for _, w := range []io.Writer{os.Stdout, os.Stderr} {
			for left := n; left > 0; left -= len(chunk) {
				_, _ = w.Write(chunk[:min(left, len(chunk))])
			}
		}
	case "emit":
		fmt.Print(args[0])
		return atoi(args[1])
	case "upper":
		b, _ := io.ReadAll(os.Stdin)
		_, _ = os.Stdout.Write(bytes.ToUpper(b))
		return atoi(args[0])
	case "count":
		n := 0
		for sc := bufio.NewScanner(os.Stdin); sc.Scan(); {
			n++
		}
		fmt.Print(n)
		return atoi(args[0])
	case "cat":
		_, _ = io.Copy(os.Stdout, os.Stdin)
	case "nested":
		inner := exec.CommandContext(context.Background(), self, helperArg, "emit", "inner", "0")
		inner.Env = minimalEnv()
		p := Harden(TierA, inner)
		var out bytes.Buffer
		p.Cmd.Stdout = &out
		if err := p.Start(); err != nil {
			fmt.Print("start: ", err)
			return 3
		}
		if err := p.Wait(); err != nil {
			fmt.Print("wait: ", err)
			return 4
		}
		fmt.Print("nested-", out.String())
	default:
		return 99
	}
	return 0
}
