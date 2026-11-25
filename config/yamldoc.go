package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"gopkg.in/yaml.v3"
)

// parseConfigDocument parses data as exactly one YAML document and rejects
// constructs the config never needs but an attacker or a typo can abuse:
//
//   - anchors and aliases (including << merge keys): alias expansion can
//     multiply a small file into a huge value ("billion laughs"), and a
//     value defined in one place silently changing another is never wanted
//     in a security policy, so they are refused outright;
//   - duplicate mapping keys: a later key silently overriding an earlier
//     one hides edits;
//   - more than one document: everything after the first would be dropped.
//
// It returns the document's root node. Nothing is expanded or decoded.
func parseConfigDocument(data []byte, sourcePath string) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: config file is empty; define version, connections, models, and security", sourcePath)
		}
		return nil, fmt.Errorf("%s: parse YAML: %s", sourcePath, secrets.Mask(err.Error()))
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, fmt.Errorf("%s: parse YAML: %s", sourcePath, secrets.Mask(err.Error()))
	default:
		return nil, fmt.Errorf("%s: multiple YAML documents are not allowed (found another document at line %d); keep a single configuration document", sourcePath, extra.Line)
	}
	if err := checkNode(&doc, sourcePath); err != nil {
		return nil, err
	}
	return &doc, nil
}

func checkNode(n *yaml.Node, sourcePath string) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("%s: line %d: YAML anchors and aliases (&name, *name, <<: *name) are not supported; write each value out in full", sourcePath, n.Line)
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]int, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind == yaml.ScalarNode {
				if first, dup := seen[key.Value]; dup {
					return fmt.Errorf("%s: line %d: duplicate key %s (first defined at line %d); remove one of them", sourcePath, key.Line, displayKey(key.Value), first)
				}
				seen[key.Value] = key.Line
			}
		}
	}
	for _, child := range n.Content {
		if err := checkNode(child, sourcePath); err != nil {
			return err
		}
	}
	return nil
}

// displayKey quotes a mapping key for an error without echoing anything
// that looks like a credential.
func displayKey(k string) string {
	if len(k) > 64 || secrets.PolicyTrigger(k) {
		return "(key not shown)"
	}
	return strconv.Quote(k)
}

// topLevelKeys maps the root mapping's scalar keys to their value nodes.
func topLevelKeys(doc *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if doc == nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return out
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if k := root.Content[i]; k.Kind == yaml.ScalarNode {
			out[k.Value] = root.Content[i+1]
		}
	}
	return out
}

// documentVersion returns the top-level version (0 when absent).
func documentVersion(doc *yaml.Node, sourcePath string) (int, error) {
	n, ok := topLevelKeys(doc)["version"]
	if !ok {
		return 0, nil
	}
	if n.Kind != yaml.ScalarNode {
		return 0, fmt.Errorf("%s: line %d: version must be a number", sourcePath, n.Line)
	}
	v, err := strconv.Atoi(strings.TrimSpace(n.Value))
	if err != nil {
		return 0, fmt.Errorf("%s: line %d: version must be a whole number, such as 2", sourcePath, n.Line)
	}
	return v, nil
}
