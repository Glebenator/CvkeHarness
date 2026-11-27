package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/recovery"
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
		return nil, yamlSyntaxError(sourcePath, err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, yamlSyntaxError(sourcePath, err)
	default:
		return nil, fmt.Errorf("%s: multiple YAML documents are not allowed (found another document at line %d); keep a single configuration document", sourcePath, extra.Line)
	}
	if err := checkNode(&doc, sourcePath); err != nil {
		return nil, err
	}
	return &doc, nil
}

func yamlSyntaxError(sourcePath string, err error) error {
	line, _, _ := strings.Cut(strings.TrimPrefix(err.Error(), "yaml: line "), ":")
	if n, err := strconv.Atoi(line); err == nil {
		return fmt.Errorf("%s: line %d: invalid YAML syntax", sourcePath, n)
	}
	return fmt.Errorf("%s: invalid YAML syntax", sourcePath)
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

const v1ConfigHint = "CvkeHarness v2 does not read v1 configuration; move this file aside and create a v2 config"

func checkTopLevelFields(doc *yaml.Node, sourcePath string) error {
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: expected a YAML mapping", sourcePath)
	}
	var examples []string
	count, mentionsV1 := 0, false
	for i := 0; i < len(root.Content); i += 2 {
		key := root.Content[i]
		if key.Kind != yaml.ScalarNode {
			return fmt.Errorf("%s: line %d: expected a top-level field name", sourcePath, key.Line)
		}
		switch key.Value {
		case "version", "connections", "models", "security", "sandbox", "env_passthrough", "tools", "recovery", "target", "notifications", "scheduler", "taint":
			continue
		case "api_keys", "safety_mode", "safety_model", "max_tokens", "routing_mode",
			"routing_enabled", "provider", "default_model", "planning_model", "execution_model",
			"curation_model", "allowed_commands", "capability_policy", "base_url",
			"memory_capture", "approved_models", "favorite_models":
			mentionsV1 = true
		}
		count++
		if len(examples) < 3 {
			examples = append(examples, displayKey(key.Value))
		}
	}
	if count == 0 {
		return nil
	}
	label := "fields"
	if count == 1 {
		label = "field"
	}
	message := fmt.Sprintf("%s: %d unknown top-level %s (%s)", sourcePath, count, label, strings.Join(examples, ", "))
	if mentionsV1 {
		message += ". " + v1ConfigHint
	}
	return errors.New(message)
}

func formatDecodeError(sourcePath string, err error) error {
	var recoveryErr *recovery.ConfigError
	if errors.As(err, &recoveryErr) {
		return fmt.Errorf("%s: %w", sourcePath, recoveryErr)
	}
	// yaml.TypeError may include the unrecognized scalar verbatim. Keep the
	// line number, plus the field name only when KnownFields rejected it.
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
		line, detail, _ := strings.Cut(typeErr.Errors[0], ": ")
		if n, err := strconv.Atoi(strings.TrimPrefix(line, "line ")); err == nil {
			if field, ok := strings.CutPrefix(detail, "field "); ok {
				if name, _, ok := strings.Cut(field, " not found in type "); ok {
					return fmt.Errorf("%s: line %d: unknown YAML field %s", sourcePath, n, displayKey(name))
				}
			}
			return fmt.Errorf("%s: line %d: invalid YAML value type", sourcePath, n)
		}
	}
	return fmt.Errorf("%s: invalid YAML fields", sourcePath)
}
