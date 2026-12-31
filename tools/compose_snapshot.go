// Stages compose source snapshots and rewrites resolved config paths back to project roots.

package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type composeSnapshot struct {
	base string
	root string
	dir  string
	bad  []string
}

func composeSnapshotBase(stateDir string) (string, error) {
	base := filepath.Join(stateDir, "compose-snapshots")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(base, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(base)
	switch {
	case err != nil:
		return "", err
	case info.Mode()&fs.ModeSymlink != 0 || !info.IsDir():
		return "", fmt.Errorf("%s is not a directory", base)
	case info.Mode().Perm() != 0o700:
		return "", fmt.Errorf("%s has mode %04o, want 0700", base, info.Mode().Perm())
	}
	if owner, ok := fileOwner(info); ok && owner != os.Getuid() {
		return "", fmt.Errorf("%s is owned by uid %d, not %d", base, owner, os.Getuid())
	}
	return base, nil
}

func (t *composeManageTool) snapshot(src *composeSource) (*composeSnapshot, error) {
	base, err := composeSnapshotBase(t.stateDir)
	if err != nil {
		return nil, fmt.Errorf("compose_manage: create the resolve snapshot: %w", err)
	}
	root, err := os.MkdirTemp(base, "s-")
	if err != nil {
		return nil, fmt.Errorf("compose_manage: create the resolve snapshot: %w", err)
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	s := &composeSnapshot{base: base, root: root, dir: filepath.Join(root, filepath.Base(src.dir))}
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

const composeSnapshotToken = "<compose-snapshot>"

func (s *composeSnapshot) rebase(config []byte, real string) (exec, canon []byte, err error) {
	if exec, err = s.rewrite(config, real, s.dir); err != nil {
		return nil, nil, err
	}
	canon, err = s.rewrite(config, real, composeSnapshotToken)
	return exec, canon, err
}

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
	if len(s.bad) > 0 {
		return nil, fmt.Errorf("the resolved spec points inside the resolve snapshot area: %s", strings.Join(s.bad, ", "))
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
	if s.base != "" && pathWithin(v, s.base) && !pathWithin(v, s.dir) {
		s.bad = append(s.bad, v)
		return v
	}
	if v == s.dir {
		return to
	}
	if rest, ok := strings.CutPrefix(v, s.dir+string(filepath.Separator)); ok {
		return to + string(filepath.Separator) + rest
	}
	return v
}
