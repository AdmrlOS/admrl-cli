// Command distmeta writes the release metadata of `make dist`: SHA256SUMS over every file of the release, and
// admrl.cdx.json, a CycloneDX 1.5 SBOM. The modules are read from the built binaries, so they are the shipped set.
//
//	distmeta -version V -date RFC3339 -assembler admrl-assemble.gz dist
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
)

const (
	sbomName = "admrl.cdx.json"
	sumsName = "SHA256SUMS"
)

type entity struct {
	Name string `json:"name"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	Type     string `json:"type"`
	Ref      string `json:"bom-ref"`
	Supplier entity `json:"supplier"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl,omitempty"`
	Hashes   []hash `json:"hashes,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type lifecycle struct {
	Phase string `json:"phase"`
}

type tools struct {
	Components []component `json:"components"`
}

type metadata struct {
	Timestamp  string      `json:"timestamp"`
	Lifecycles []lifecycle `json:"lifecycles"`
	Tools      tools       `json:"tools"`
	Authors    []entity    `json:"authors"`
	Component  component   `json:"component"`
	Supplier   entity      `json:"supplier"`
}

type bom struct {
	Format       string       `json:"bomFormat"`
	Spec         string       `json:"specVersion"`
	Serial       string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

func main() {
	version := flag.String("version", "", "release version")
	date := flag.String("date", "", "build time, RFC 3339")
	assembler := flag.String("assembler", "", "gzip of the embedded assembler")
	flag.Parse()
	if flag.NArg() != 1 || *version == "" || *date == "" || *assembler == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := write(flag.Arg(0), *version, *date, *assembler); err != nil {
		fmt.Fprintln(os.Stderr, "distmeta:", err)
		os.Exit(1)
	}
}

func write(dir, version, date, assembler string) error {
	binaries, err := filepath.Glob(filepath.Join(dir, "admrl-*"))
	if err != nil {
		return err
	}
	if len(binaries) == 0 {
		return fmt.Errorf("no admrl-* binaries in %s", dir)
	}
	slices.Sort(binaries)

	embedded, err := gunzip(assembler)
	if err != nil {
		return err
	}
	asm, err := buildinfo.Read(bytes.NewReader(embedded))
	if err != nil {
		return fmt.Errorf("%s: %w", assembler, err)
	}

	app := component{Type: "application", Ref: "pkg:generic/admrl@" + version, Supplier: entity{"Admiral"}, Name: "admrl", Version: version}
	app.PURL = app.Ref
	// Its bytes differ for each architecture, so it has no hash of its own: the binaries that embed it do.
	asmPart := component{Type: "application", Ref: "admrl-assemble", Supplier: entity{"Admiral"}, Name: "admrl-assemble", Version: version}

	var sums strings.Builder
	files, cliModules, all := []component{}, map[string]component{}, map[string]component{}
	for _, path := range binaries {
		data, err := os.ReadFile(path) // #nosec G304 -- a file found in the release directory
		if err != nil {
			return err
		}
		info, err := buildinfo.Read(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		name, sum := filepath.Base(path), sha256Hex(data)
		fmt.Fprintf(&sums, "%s  %s\n", sum, name)
		files = append(files, component{Type: "file", Ref: name, Supplier: app.Supplier, Name: name, Version: version, Hashes: []hash{{"SHA-256", sum}}})
		addModules(info, cliModules)
	}
	asmModules := map[string]component{}
	addModules(asm, asmModules)
	for _, set := range []map[string]component{cliModules, asmModules} {
		for ref, c := range set {
			all[ref] = c
		}
	}

	doc := bom{
		Format: "CycloneDX", Spec: "1.5", Serial: serial(sums.String()), Version: 1,
		Metadata: metadata{
			Timestamp: date, Lifecycles: []lifecycle{{"build"}}, Authors: []entity{{"Admiral"}},
			Tools:     tools{[]component{{Type: "application", Ref: "distmeta", Supplier: entity{"Admiral"}, Name: "distmeta", Version: version}}},
			Component: app, Supplier: entity{"Admiral"},
		},
		Components: append(files, asmPart),
	}
	top := dependency{app.Ref, []string{}}
	for _, f := range files {
		top.DependsOn = append(top.DependsOn, f.Ref)
		doc.Dependencies = append(doc.Dependencies, dependency{f.Ref, append([]string{asmPart.Ref}, refs(cliModules)...)})
	}
	doc.Dependencies = append(doc.Dependencies, top, dependency{asmPart.Ref, refs(asmModules)})
	for _, ref := range refs(all) {
		doc.Components = append(doc.Components, all[ref])
	}

	out, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	fmt.Fprintf(&sums, "%s  %s\n", sha256Hex(out), sbomName)
	return errors.Join(
		os.WriteFile(filepath.Join(dir, sbomName), out, 0o644),                   // #nosec G306 -- a public release file
		os.WriteFile(filepath.Join(dir, sumsName), []byte(sums.String()), 0o644), // #nosec G306 -- a public release file
	)
}

// addModules adds the Go standard library and every module linked into a binary, a replaced one as its replacement.
func addModules(info *debug.BuildInfo, set map[string]component) {
	add := func(path, version string) {
		ref := "pkg:golang/" + strings.ToLower(path) + "@" + strings.ReplaceAll(version, "+", "%2B")
		set[ref] = component{Type: "library", Ref: ref, Supplier: entity{supplier(path)}, Name: path, Version: version, PURL: ref}
	}
	add("stdlib", strings.TrimPrefix(info.GoVersion, "go"))
	for _, m := range info.Deps {
		if m.Replace != nil && !strings.HasPrefix(m.Replace.Path, ".") && !strings.HasPrefix(m.Replace.Path, "/") {
			m = m.Replace
		}
		add(m.Path, m.Version)
	}
}

// supplier is who publishes a module: the owner on GitHub, else the domain of its import path.
func supplier(path string) string {
	parts := strings.Split(path, "/")
	switch {
	case path == "stdlib" || parts[0] == "golang.org":
		return "The Go Authors"
	case parts[0] != "github.com" || len(parts) < 2:
		return parts[0]
	case strings.EqualFold(parts[1], "AdmrlOS") || parts[1] == "qdynamicsco":
		return "Admiral"
	default:
		return parts[1]
	}
}

func refs(set map[string]component) []string {
	out := make([]string, 0, len(set))
	for ref := range set {
		out = append(out, ref)
	}
	slices.Sort(out)
	return out
}

// serial is a version 8 UUID of the release's sums, so the same release gives the same document.
func serial(sums string) string {
	h := sha256.Sum256([]byte(sums))
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func gunzip(path string) (_ []byte, err error) {
	f, err := os.Open(path) // #nosec G304 -- the build's own output, named by the Makefile
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	const limit = 1 << 30
	data, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err == nil && len(data) > limit {
		err = fmt.Errorf("%s is over %d bytes", path, limit)
	}
	return data, err
}
