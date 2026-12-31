// Rewrites relative host paths in raw compose files to absolute paths under the real project directory.

package tools

import (
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type composePathRewriter struct {
	in      *composeInspect
	file    string
	dir     string
	seen    map[*yaml.Node]bool
	changed bool
}

func (in *composeInspect) rebasePaths(file, base string, data []byte) []byte {
	var root yaml.Node
	if yaml.Unmarshal(data, &root) != nil || len(root.Content) == 0 {
		return data
	}
	r := &composePathRewriter{in: in, file: file, dir: filepath.Join(in.src.dir, base), seen: map[*yaml.Node]bool{}}
	doc := composeDeref(root.Content[0])
	if doc.Kind != yaml.MappingNode {
		return data
	}
	for _, services := range composeValues(doc, "services") {
		for i := 1; i < len(services.Content); i += 2 {
			r.service("service "+services.Content[i-1].Value, composeDeref(services.Content[i]))
		}
	}
	for _, kind := range []string{"secrets", "configs"} {
		for _, top := range composeValues(doc, kind) {
			for i := 1; i < len(top.Content); i += 2 {
				for _, f := range composeValues(composeDeref(top.Content[i]), "file") {
					r.path(strings.TrimSuffix(kind, "s")+" "+top.Content[i-1].Value, "file", f)
				}
			}
		}
	}
	if !r.changed {
		return data
	}
	out, err := yaml.Marshal(&root)
	if err != nil {
		in.refuse("compose file %s cannot be rewritten with absolute host paths", file)
		return data
	}
	return out
}

func (r *composePathRewriter) service(owner string, svc *yaml.Node) {
	for _, vols := range composeValues(svc, "volumes") {
		if vols.Kind != yaml.SequenceNode {
			continue
		}
		for _, v := range vols.Content {
			v = composeDeref(v)
			switch v.Kind {
			case yaml.ScalarNode:
				r.short(owner, v)
			case yaml.MappingNode:
				for _, typ := range composeValues(v, "type") {
					switch {
					case strings.Contains(typ.Value, "$"):
						r.in.refuse("%s: volumes type %s uses a variable; spell it literally", owner, typ.Value)
					case typ.Value == "bind":
						for _, src := range composeValues(v, "source") {
							r.path(owner, "volumes source", src)
						}
					}
				}
			}
		}
	}
}

func (r *composePathRewriter) short(owner string, n *yaml.Node) {
	if r.seen[n] || len(n.Value) <= 2 {
		return
	}
	v := n.Value
	colon, dollar := strings.IndexByte(v, ':'), strings.IndexByte(v, '$')
	if dollar >= 0 && (colon < 0 || dollar < colon) {
		if !strings.HasPrefix(v, "/") {
			r.in.refuse("%s: volumes %s takes its host path or volume name from a variable; spell it literally", owner, v)
		}
		return
	}
	if colon < 0 {
		return
	}
	src, rest := v[:colon], v[colon:]
	if src == "" || (src[0] != '.' && src[0] != '~') {
		return
	}
	abs, ok := r.resolve(owner, "volumes", src)
	if !ok {
		return
	}
	if strings.Contains(abs, ":") {
		r.in.refuse("%s: volumes %s resolves to %s, which contains a colon; use the long volume syntax", owner, v, abs)
		return
	}
	r.set(n, abs+rest)
}

func (r *composePathRewriter) path(owner, field string, n *yaml.Node) {
	n = composeDeref(n)
	if n.Kind != yaml.ScalarNode || r.seen[n] {
		return
	}
	v := n.Value
	if strings.Contains(v, "$") {
		if !strings.HasPrefix(v, "/") {
			r.in.refuse("%s: %s %s takes its host path from a variable; spell it literally", owner, field, v)
		}
		return
	}
	if v == "" || filepath.IsAbs(v) {
		return
	}
	if abs, ok := r.resolve(owner, field, v); ok {
		r.set(n, abs)
	}
}

func (r *composePathRewriter) resolve(owner, field, p string) (string, bool) {
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		return filepath.Join(r.in.t.home, p[1:]), true
	case strings.HasPrefix(p, "~"):
		r.in.refuse("%s: %s %s names another user's home; spell the path literally", owner, field, p)
		return "", false
	}
	return filepath.Join(r.dir, p), true
}

func (r *composePathRewriter) set(n *yaml.Node, v string) {
	r.seen[n] = true
	if n.Value != v {
		n.Value, n.Tag, n.Style, r.changed = v, "!!str", yaml.DoubleQuotedStyle, true
	}
}

func composeDeref(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && n.Alias != nil && i < 64; i++ {
		n = n.Alias
	}
	return n
}

func composeValues(m *yaml.Node, key string) []*yaml.Node {
	return composeCollect(composeDeref(m), key, 0)
}

func composeCollect(m *yaml.Node, key string, depth int) []*yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode || depth > 16 {
		return nil
	}
	var out []*yaml.Node
	for i := 1; i < len(m.Content); i += 2 {
		k, v := m.Content[i-1], m.Content[i]
		switch {
		case k.Value == key && k.Tag != "!!merge":
			out = append(out, composeDeref(v))
		case k.Tag == "!!merge" || k.Value == "<<":
			v = composeDeref(v)
			srcs := []*yaml.Node{v}
			if v.Kind == yaml.SequenceNode {
				srcs = v.Content
			}
			for _, s := range srcs {
				out = append(out, composeCollect(composeDeref(s), key, depth+1)...)
			}
		}
	}
	return out
}
