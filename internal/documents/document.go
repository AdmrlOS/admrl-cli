// Package documents handles Admiral's Kubernetes-shaped resource documents
// (apiVersion/kind/metadata/spec/status) generically: the body stays a
// map[string]any so fields the backend adds later round-trip untouched,
// and only metadata is typed.
package documents

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// APIVersion is the document group/version the backend serves.
const APIVersion = "admrl.co/v1"

// Metadata is the typed view of metadata.
type Metadata struct {
	ID              string
	Name            string
	Generation      int64
	ResourceVersion string
	Kind            string
	APIVersion      string
}

// Document is one resource document.
type Document struct {
	Object map[string]any
}

// Kind returns the document kind ("Device", "Fleet", "Configuration", "Organisation").
func (d *Document) Kind() string { s, _ := d.Object["kind"].(string); return s }

// Meta returns the typed metadata.
func (d *Document) Meta() Metadata {
	m := Metadata{Kind: d.Kind()}
	m.APIVersion, _ = d.Object["apiVersion"].(string)
	md, _ := d.Object["metadata"].(map[string]any)
	m.ID = scalarString(md["id"])
	m.Name = scalarString(md["name"])
	m.ResourceVersion = scalarString(md["resourceVersion"])
	switch g := md["generation"].(type) {
	case json.Number:
		m.Generation, _ = g.Int64()
	case float64:
		m.Generation = int64(g)
	case string:
		_, _ = fmt.Sscan(g, &m.Generation)
	}
	return m
}

// Ref is "device/<name or id>" for messages.
func (d *Document) Ref() string {
	m := d.Meta()
	n := m.Name
	if n == "" {
		n = m.ID
	}
	return strings.ToLower(m.Kind) + "/" + n
}

func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

// WithoutStatus returns a shallow copy without status (read-only, never
// sent back to the server).
func (d *Document) WithoutStatus() *Document {
	c := make(map[string]any, len(d.Object))
	for k, v := range d.Object {
		if k != "status" {
			c[k] = v
		}
	}
	return &Document{Object: c}
}

// JSON encodes the document.
func (d *Document) JSON() ([]byte, error) { return json.Marshal(d.Object) }

// YAML encodes the document.
func (d *Document) YAML() ([]byte, error) { return yaml.Marshal(d.Object) }

// Equal reports whether two documents have the same content.
func Equal(a, b *Document) bool {
	ja, err1 := json.Marshal(a.Object)
	jb, err2 := json.Marshal(b.Object)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

// DecodeJSON reads one JSON object, keeping numbers exact.
func DecodeJSON(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("empty document")
	}
	return m, nil
}

// DecodeAny reads any JSON value, keeping numbers exact.
func DecodeAny(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

// FromJSON parses a server document.
func FromJSON(b []byte) (*Document, error) {
	m, err := DecodeJSON(b)
	if err != nil {
		return nil, err
	}
	return &Document{Object: m}, nil
}

// Parse reads one or more YAML (or JSON) documents separated by "---".
// Empty documents are skipped.
func Parse(b []byte) ([]*Document, error) {
	var out []*Document
	for i, part := range splitYAML(b) {
		if len(bytes.TrimSpace(stripComments(part))) == 0 {
			continue
		}
		j, err := yaml.YAMLToJSON(part)
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		m, err := DecodeJSON(j)
		if err != nil {
			return nil, fmt.Errorf("document %d: not an object: %w", i+1, err)
		}
		out = append(out, &Document{Object: m})
	}
	if len(out) == 0 {
		return nil, errors.New("no documents found")
	}
	return out, nil
}

func splitYAML(b []byte) [][]byte {
	var parts [][]byte
	var cur bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimRight(line, " \t\r") == "---" {
			parts = append(parts, append([]byte(nil), cur.Bytes()...))
			cur.Reset()
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	parts = append(parts, cur.Bytes())
	return parts
}

func stripComments(b []byte) []byte {
	var out bytes.Buffer
	for _, l := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(l); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		out.WriteString(l)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// Resource maps a kind or CLI resource word to its URL collection.
func Resource(word string) (plural, kind string, ok bool) {
	switch strings.ToLower(word) {
	case "device", "devices", "dev", "devs":
		return "devices", "Device", true
	case "fleet", "fleets":
		return "fleets", "Fleet", true
	case "configuration", "configurations", "config", "configs", "cfg":
		return "configurations", "Configuration", true
	case "organisation", "organisations", "organization", "organizations", "org", "orgs":
		return "organisations", "Organisation", true
	}
	return "", "", false
}

// ToYAML renders any JSON value as YAML.
func ToYAML(v any) ([]byte, error) { return yaml.Marshal(v) }
