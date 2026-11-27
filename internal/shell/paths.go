package shell

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// errUnverifiable marks an operand whose real target could not be
// established. Such a command is never auto-allowed.
var errUnverifiable = errors.New("path cannot be verified")

// resolution is what an operand actually names on this host.
type resolution struct {
	// real is the symlink-free path that would be opened ("" if unknown).
	real string
	// device is set for a block or character device.
	device bool
	// refused is safefs's refusal of the canonical target: a protected or
	// credential path (also under its on-disk spelling or identity) or a
	// kernel pseudo-filesystem.
	refused error
}

// checkPaths re-checks every operand against the host. The classifier only
// matches lexically; here each operand is resolved by an openat-style walk
// (internal/safefs) that is not limited by PATH_MAX, and the deny list is
// applied to the real path, to the path the kernel reports for the opened
// descriptor (its canonical on-disk spelling, which catches case and
// Unicode-folding variants) and to its identity. An operand that cannot be
// resolved for any reason other than not existing makes the command need
// approval.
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
		res, err := resolveOperand(fsys, abs)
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
		})
		if protectCritical && CriticalMutation(real, opts.Home) && !CriticalMutation(lexical, opts.Home) && changed {
			x.addRuntimeEffect(sp.SettingUnknownCommands, criticalResolutionEffect, p)
		}
		// A readable startup file is still never written, through a link
		// either (a token-bearing one is already denied above).
		if protectCritical && changed && !realDenied && startupPath(real) && !startupPath(lexical) {
			x.addRuntimeEffect(sp.SettingCredentialAccess, startupResolutionEffect, p)
		}
	}
	return bindings
}

// ProtectedDetail describes a path that resolves to a protected target
// without naming the resolved file: "path resolves into ~/.ssh" (the
// protected entry, home-relative), or a generic phrase for a credential
// file matched by name. Every refusal shown to the model uses it.
func ProtectedDetail(entry, home string) string { return protectedResolutionDetail(entry, home) }

func protectedResolutionDetail(entry, home string) string {
	if entry == "" {
		return "path resolves to a protected or credential-bearing path"
	}
	if home != "" {
		homes := []string{home}
		if real, err := filepath.EvalSymlinks(home); err == nil && real != home {
			homes = append(homes, real) // /var -> /private/var on macOS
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

// resolveOperand resolves abs the way the child will open it. Regular files
// and directories are opened through safefs, which walks component by
// component with openat (no PATH_MAX limit on the spelling), refuses
// protected targets by real path, descriptor path and identity, and refuses
// multiply linked files. Other existing objects (devices, FIFOs, sockets)
// are only classified, never opened. A missing leaf is resolved through its
// existing parents.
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
		// Canonicalize and deny-check the deepest existing directory too.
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

// classifySpecial resolves a device, FIFO or socket without opening it.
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

// resolveMissing splits a path whose leaf does not exist yet (a file a
// command would create) into its deepest existing ancestor, resolved, and
// the missing components below it, without cleaning away ".." before it has
// been interpreted at a symlink. Any error other than "does not exist" is
// returned.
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
		abs = strings.TrimRight(abs, string(filepath.Separator))
		dir, base := filepath.Split(abs)
		if dir == "" || base == ".." {
			return "", nil, fmt.Errorf("%w: %s has no resolvable parent", errUnverifiable, abs)
		}
		suffix = append(suffix, base)
		abs = dir
	}
}
