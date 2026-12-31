// Verifies command operand paths via safefs and detects symlinked protected or critical targets.

package shell

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

var errUnverifiable = errors.New("path cannot be verified")

type resolution struct {
	real    string
	device  bool
	refused error
}

func (x *Execution) checkPaths() []string {
	a, opts := &x.assessment, x.engine.Options
	set := opts.Protected
	fsys, err := safefs.New(safefs.Options{Protected: &set})
	if err != nil {
		x.addRuntimeEffect(sp.SettingUnknownCommands, "path checks are unavailable: "+err.Error(), "")
		return nil
	}
	paths := append([]string{opts.Dir}, a.paths...)
	var bindings []string
	seen := make(map[string]bool)
	protectCritical := x.engine.Policy.Bool(sp.SettingProtectCritical)
	for _, p := range paths {
		if p == "" || p == "-" || seen[p] {
			continue
		}
		seen[p] = true
		abs := p
		if !filepath.IsAbs(p) {
			abs = opts.Dir + string(filepath.Separator) + p
		}
		lexical := filepath.Clean(abs)
		lexicalDenied := deniedPath(lexical, opts, protectCritical)
		if p == opts.Dir && lexicalDenied {
			x.addRuntimeEffect(sp.SettingCredentialAccess, "working directory is protected", lexical)
		}
		res, err := resolution{real: lexical}, error(nil)
		if x.engine.Scene == nil {
			res, err = resolveOperand(fsys, abs)
		}
		if errors.Is(err, safefs.ErrHardLink) && slices.Contains(a.executables, p) {
			if r, rerr := x.engine.resolve(p); rerr == nil && r.SystemOwned {
				res, err = resolution{real: r.RealPath}, nil
			}
		}
		if err != nil {
			x.addRuntimeEffect(sp.SettingUnknownCommands, errUnverifiable.Error(), p)
			bindings = append(bindings, abs, "unverifiable")
			continue
		}
		if res.refused != nil {
			if !lexicalDenied && !(errors.Is(res.refused, safefs.ErrPseudoFS) && rawPath(lexical)) {
				entry := safefs.ProtectedEntry(res.refused)
				x.addRuntimeEffect(sp.SettingCredentialAccess, protectedResolutionDetail(entry, opts.Home), p)
			}
			bindings = append(bindings, abs, "refused")
			continue
		}
		real := res.real
		bindings = append(bindings, abs, real)
		if x.reals == nil {
			x.reals = make(map[string]string)
		}
		x.reals[secrets.Mask(lexical)] = real
		if !rawPath(lexical) && (rawPath(real) || res.device) {
			x.addRuntimeEffect(sp.SettingRawDeviceAccess, "path resolves to a raw device", p)
		}
		realDenied := deniedPath(real, opts, protectCritical)
		if realDenied && !lexicalDenied {
			entry, _ := opts.Protected.Contains(real)
			x.addRuntimeEffect(sp.SettingCredentialAccess, protectedResolutionDetail(entry, opts.Home), p)
		}
		if !realDenied && !lexicalDenied && pathKey(real) != pathKey(lexical) {
			if x.resolved == nil {
				x.resolved = make(map[string]string)
			}
			x.resolved[secrets.Mask(lexical)] = secrets.Mask(real)
		}
		changed := slices.ContainsFunc(a.Effects, func(e sp.Effect) bool {
			return e.Target == secrets.Mask(lexical) && filesystemChange(e.Setting)
		}) || a.pathUse[p]&pathFloating != 0
		if protectCritical && CriticalMutation(real, opts.Home) && !CriticalMutation(lexical, opts.Home) && changed {
			x.addRuntimeEffect(sp.SettingUnknownCommands, criticalResolutionEffect, p)
		}
		if protectCritical && changed && !realDenied && startupPath(real) && !startupPath(lexical) {
			x.addRuntimeEffect(sp.SettingCredentialAccess, startupResolutionEffect, p)
		}
	}
	return bindings
}

func ProtectedDetail(entry, home string) string { return protectedResolutionDetail(entry, home) }

func protectedResolutionDetail(entry, home string) string {
	if entry == "" {
		return "path resolves to a protected or credential-bearing path"
	}
	if home != "" {
		homes := []string{home}
		if real, err := filepath.EvalSymlinks(home); err == nil && real != home {
			homes = append(homes, real)
		}
		for _, h := range homes {
			if rel, err := filepath.Rel(h, entry); err == nil && filepath.IsLocal(rel) {
				return "path resolves into ~/" + filepath.ToSlash(rel)
			}
		}
	}
	return "path resolves into " + entry
}

func filesystemChange(setting string) bool {
	switch setting {
	case sp.SettingFileAppend, sp.SettingFileCreate, sp.SettingFileDelete, sp.SettingFileOverwrite:
		return true
	default:
		return false
	}
}

func resolveOperand(fsys *safefs.FS, abs string) (resolution, error) {
	f, err := fsys.OpenFile(abs)
	if err == nil {
		real := f.RealPath()
		_ = f.Close()
		return resolution{real: real}, nil
	}
	if errors.Is(err, safefs.ErrNotRegular) {
		d, derr := fsys.OpenDir(abs)
		if derr == nil {
			real := d.RealPath()
			_ = d.Close()
			return resolution{real: real}, nil
		}
		if !errors.Is(derr, syscall.ENOTDIR) {
			err = derr
		} else {
			return classifySpecial(abs)
		}
	}
	switch {
	case errors.Is(err, safefs.ErrProtected), errors.Is(err, safefs.ErrPseudoFS):
		return resolution{refused: err}, nil
	case errors.Is(err, fs.ErrNotExist):
		parent, suffix, err := resolveMissing(abs)
		if err != nil {
			return resolution{}, err
		}
		d, err := fsys.OpenDir(parent)
		switch {
		case errors.Is(err, safefs.ErrProtected), errors.Is(err, safefs.ErrPseudoFS):
			return resolution{refused: err}, nil
		case err != nil:
			return resolution{}, err
		}
		parent = d.RealPath()
		_ = d.Close()
		return resolution{real: filepath.Join(append([]string{parent}, suffix...)...)}, nil
	}
	return resolution{}, err
}

func classifySpecial(abs string) (resolution, error) {
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return resolution{}, err
	}
	fi, err := os.Lstat(real)
	if err != nil {
		return resolution{}, err
	}
	return resolution{real: real, device: fi.Mode()&os.ModeDevice != 0}, nil
}

func resolveMissing(abs string) (string, []string, error) {
	var suffix []string
	for {
		real, err := filepath.EvalSymlinks(abs)
		if err == nil {
			slices.Reverse(suffix)
			return real, suffix, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", nil, err
		}
		for len(abs) > 0 && os.IsPathSeparator(abs[len(abs)-1]) {
			abs = abs[:len(abs)-1]
		}
		dir, base := filepath.Split(abs)
		if dir == "" || base == "" || base == ".." {
			return "", nil, fmt.Errorf("%w: %s has no resolvable parent", errUnverifiable, abs)
		}
		suffix = append(suffix, base)
		abs = dir
	}
}
