package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// composeSnapshot is a private copy of the verified bytes of every file
// docker compose reads by path while it resolves a project: the compose
// file, the project .env, env_file and label_file entries, include and
// extends targets. The gate reads each through a held directory, but
// compose re-opens them by path, following symlinks, so a writer to the
// project directory could swap .env for ~/.aws/credentials between the
// check and compose's read. Compose therefore resolves inside the
// snapshot (--project-directory, --env-file); the resolved spec is
// rebased onto the real project directory (bind mounts, build contexts,
// secret and config files keep their real host paths), except the
// environment and label files compose itself reads again on later
// commands, which keep pointing into the snapshot. The snapshot lives in
// the harness state directory (0700) for one Review or Run.
type composeSnapshot struct {
	root string // removed by close
	dir  string // the project directory inside it
}

// snapshot writes src's verified files below a new private directory whose
// last component is the project directory's own name, so compose derives
// the same project name.
func (t *composeManageTool) snapshot(src *composeSource) (*composeSnapshot, error) {
	base := filepath.Join(t.stateDir, "compose-snapshots")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, fmt.Errorf("compose_manage: create the resolve snapshot: %w", err)
	}
	root, err := os.MkdirTemp(base, "s-")
	if err != nil {
		return nil, fmt.Errorf("compose_manage: create the resolve snapshot: %w", err)
	}
	// Compose reports resolved paths; compare them with the real path.
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	s := &composeSnapshot{root: root, dir: filepath.Join(root, filepath.Base(src.dir))}
	fail := func(err error) (*composeSnapshot, error) {
		s.close()
		return nil, fmt.Errorf("compose_manage: write the resolve snapshot: %w", err)
	}
	if err := os.Mkdir(s.dir, 0o700); err != nil {
		return fail(err)
	}
	main, err := filepath.Rel(src.dir, src.file)
	if err != nil || !pathWithin(src.file, src.dir) {
		return fail(fmt.Errorf("the compose file is outside the project"))
	}
	files := []composeRef{{rel: main, data: src.raw}}
	for _, ref := range src.refs {
		if !ref.missing {
			files = append(files, ref)
		}
	}
	written := map[string]bool{}
	for _, f := range files {
		if written[f.rel] {
			continue
		}
		written[f.rel] = true
		path := filepath.Join(s.dir, f.rel)
		if !pathWithin(path, s.dir) {
			return fail(fmt.Errorf("%s is outside the project", f.rel))
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fail(err)
		}
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(err)
		}
		_, werr := out.Write(f.data)
		if cerr := out.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fail(werr)
		}
	}
	return s, nil
}

func (s *composeSnapshot) close() {
	if s != nil {
		_ = os.RemoveAll(s.root)
	}
}

// composeSnapshotToken stands for the snapshot directory in the canonical
// spec the plan digest binds, so Review and Run (each with its own
// snapshot) bind the same plan.
const composeSnapshotToken = "<compose-snapshot>"

// rebase returns the resolved spec compose produced inside the snapshot
// with every path below it moved back to the real project directory, except
// services' env_file and label_file entries (which compose reads again and
// so keep pointing into the snapshot), and the canonical form of that spec
// (the snapshot directory there replaced by composeSnapshotToken).
func (s *composeSnapshot) rebase(config []byte, real string) (exec, canon []byte, err error) {
	if exec, err = s.rewrite(config, real, s.dir); err != nil {
		return nil, nil, err
	}
	canon, err = s.rewrite(config, real, composeSnapshotToken)
	return exec, canon, err
}

// rewrite moves every string at or below the snapshot directory: to cli in
// a service's env_file and label_file entries, to real everywhere else.
func (s *composeSnapshot) rewrite(config []byte, real, cli string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(config))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, fmt.Errorf("the resolved spec is not a JSON object")
	}
	var walk func(v any, to string) any
	walk = func(v any, to string) any {
		switch v := v.(type) {
		case string:
			return s.move(v, to)
		case []any:
			for i := range v {
				v[i] = walk(v[i], to)
			}
		case map[string]any:
			for k, e := range v {
				v[k] = walk(e, to)
			}
		}
		return v
	}
	for k, v := range doc {
		services, ok := v.(map[string]any)
		if k != "services" || !ok {
			doc[k] = walk(v, real)
			continue
		}
		for name, svc := range services {
			fields, ok := svc.(map[string]any)
			if !ok {
				services[name] = walk(svc, real)
				continue
			}
			for f, fv := range fields {
				to := real
				if f == "env_file" || f == "label_file" {
					to = cli
				}
				fields[f] = walk(fv, to)
			}
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func (s *composeSnapshot) move(v, to string) string {
	if v == s.dir {
		return to
	}
	if rest, ok := strings.CutPrefix(v, s.dir+string(filepath.Separator)); ok {
		return to + string(filepath.Separator) + rest
	}
	return v
}
