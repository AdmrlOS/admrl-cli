package devsync

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

func write(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(p, old, old)
	return p
}

func paths(tr *Tree) []string {
	var out []string
	for _, e := range tr.Entries {
		out = append(out, e.Path)
	}
	return out
}

func TestBuildTreeIgnoreRules(t *testing.T) {
	root := t.TempDir()
	write(t, root, "main.go", "package main")
	write(t, root, ".gitignore", "*.log\nbuild/\n!keep.log\n")
	write(t, root, "a.log", "x")
	write(t, root, "keep.log", "x")
	write(t, root, "build/out.bin", "x")
	write(t, root, ".git/config", "x")
	write(t, root, ".admrl/objects/x", "x")
	write(t, root, "sub/.gitignore", "secret\n")
	write(t, root, "sub/secret", "x")
	write(t, root, "sub/ok.txt", "x")
	write(t, root, "other/secret", "kept: nested rule is scoped")
	write(t, root, ".admrlignore", "tmp/\n!a.log\n")
	write(t, root, "tmp/x", "x")
	tr, err := BuildTree(root, "", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := ".admrlignore,.gitignore,a.log,keep.log,main.go,other/secret,sub/.gitignore,sub/ok.txt"
	if got := strings.Join(paths(tr), ","); got != want {
		t.Fatalf("paths\n got %s\nwant %s", got, want)
	}
	if tr.Hash != wire.ManifestHash(tr.Entries) || tr.Local["main.go"] == "" {
		t.Fatal("hash or local map missing")
	}
}

func TestBuildTreeCustomIgnoreFileAndPrefix(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.txt", "a")
	write(t, root, "b.txt", "b")
	write(t, root, ".devignore", "b.txt\n")
	tr, err := BuildTree(root, "pre/fix", WalkOptions{IgnoreFile: ".devignore"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths(tr), ","); got != "pre/fix/.devignore,pre/fix/a.txt" {
		t.Fatal(got)
	}
}

func TestEmptyFileAndExec(t *testing.T) {
	root := t.TempDir()
	write(t, root, "empty", "")
	p := write(t, root, "run.sh", "#!/bin/sh\n")
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	tr, err := BuildTree(root, "", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range tr.Entries {
		switch e.Path {
		case "empty":
			if e.SHA256 != wire.EmptyFileSHA256 || e.Size != 0 {
				t.Fatalf("empty: %+v", e)
			}
		case "run.sh":
			if runtime.GOOS != "windows" && !e.Exec {
				t.Fatal("exec bit lost")
			}
		}
	}
}

func TestIsExecWindowsRules(t *testing.T) {
	root := t.TempDir()
	shebang := write(t, root, "tool", "#!/usr/bin/env python\n")
	plain := write(t, root, "notes.txt", "hello")
	for _, tc := range []struct {
		name, abs string
		want      bool
	}{
		{"a/b.exe", plain, true}, {"x.SH", plain, true}, {"tool", shebang, true},
		{"notes.txt", plain, false}, {"missing", filepath.Join(root, "nope"), false},
	} {
		if got := isExec("windows", tc.name, 0o644, tc.abs); got != tc.want {
			t.Errorf("windows isExec(%s)=%v", tc.name, got)
		}
	}
	if !isExec("linux", "f", 0o755, "") || isExec("linux", "f", 0o644, "") {
		t.Fatal("unix rule is the mode bit")
	}
}

func TestIncrementalRehash(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	cp := filepath.Join(dir, "m.idx")
	write(t, root, "a.txt", "aaaa")
	write(t, root, "b.txt", "bbbb")
	c := OpenCache(cp)
	tr1, err := BuildTree(root, "", WalkOptions{Cache: c})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	// Poison the cached hash of a.txt: an unchanged (size, mtime) must reuse it.
	c2 := OpenCache(cp)
	rec := c2.data.Files["a.txt"]
	rec.SHA = strings.Repeat("ab", 32)
	c2.data.Files["a.txt"] = rec
	// b.txt changes content at the same size and a new mtime: rehashed.
	p := write(t, root, "b.txt", "BBBB")
	_ = os.Chtimes(p, time.Now().Add(-30*time.Minute), time.Now().Add(-30*time.Minute))
	tr2, err := BuildTree(root, "", WalkOptions{Cache: c2})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]wire.Entry{}
	for _, e := range tr2.Entries {
		by[e.Path] = e
	}
	if by["a.txt"].SHA256 != strings.Repeat("ab", 32) {
		t.Fatal("unchanged file was rehashed")
	}
	if by["b.txt"].SHA256 == tr1.Entries[1].SHA256 {
		t.Fatal("changed file kept the stale hash")
	}
	// A file modified moments before the index was written is rehashed (racy).
	c3 := OpenCache(cp)
	now := time.Now().UnixNano()
	c3.data.WrittenNs = now
	c3.data.Files["a.txt"] = cacheRec{Size: rec.Size, Mtime: now - 1e9, SHA: "x"}
	if _, ok := c3.lookup("a.txt", rec.Size, now-1e9); ok {
		t.Fatal("racy window not applied")
	}
}

func TestCacheBaselineRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "m.idx")
	c := OpenCache(p)
	es := []wire.Entry{{Path: "a", Kind: wire.KindFile, SHA256: "x"}}
	h := wire.ManifestHash(es)
	c.SetApplied(h, es)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	got, ok := OpenCache(p).Baseline(h)
	if !ok || len(got) != 1 || got[0].Path != "a" {
		t.Fatalf("baseline %v %v", got, ok)
	}
	if _, ok := OpenCache(p).Baseline("other"); ok {
		t.Fatal("baseline for the wrong hash")
	}
	if os.WriteFile(p, []byte("not json"), 0o600) != nil {
		t.Fatal()
	}
	if _, ok := OpenCache(p).Baseline(h); ok {
		t.Fatal("corrupt cache must be empty")
	}
	if CachePath("/x", "/opt/app") != filepath.Join("/x", "opt_app.idx") || MountFileName("volume:data") != "volume_data" || MountFileName("/") != "root" {
		t.Fatal("mount file names")
	}
}

func TestRefusals(t *testing.T) {
	root := t.TempDir()
	write(t, root, "big.bin", strings.Repeat("x", 100))
	write(t, root, "fine.txt", "ok")
	if runtime.GOOS != "windows" {
		write(t, root, "dir/NUL.txt", "x")
		write(t, root, "com1", "x")
	}
	_, err := BuildTree(root, "", WalkOptions{MaxFileSize: 50})
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Fatalf("want RefusedError, got %v", err)
	}
	joined := strings.Join(re.Problems, "\n")
	if CheckElement(strings.Repeat("n", 256)) == "" || CheckElement(strings.Repeat("n", 255)) != "" {
		t.Error("255 byte limit")
	}
	for _, w := range []string{"big.bin", "limit"} {
		if !strings.Contains(joined, w) {
			t.Errorf("missing %q in\n%s", w, joined)
		}
	}
	if runtime.GOOS != "windows" && (!strings.Contains(joined, "NUL.txt") || !strings.Contains(joined, "com1")) {
		t.Errorf("reserved names not refused:\n%s", joined)
	}
	if !strings.Contains(re.Error(), "refusing to sync") {
		t.Fatal(re.Error())
	}
}

func TestReservedNames(t *testing.T) {
	for n, want := range map[string]bool{
		"CON": true, "con.txt": true, "Nul": true, "aux.tar.gz": true, "COM1": true, "lpt9.log": true, "COM0": false,
		"COM10": false, "console": false, "com¹": true, "x.con": false, "": false, "CONIN$": true,
	} {
		if got := IsReservedName(n); got != want {
			t.Errorf("IsReservedName(%q)=%v", n, got)
		}
	}
	if CheckElement("a\x00b") == "" || CheckElement("\xff") == "" || CheckElement("ok") != "" {
		t.Fatal("CheckElement")
	}
}

func TestCollisions(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "f", "x")
	st, _ := os.Lstat(f)
	rh, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	for _, tc := range []struct{ a, b string }{
		{"README.md", "readme.md"},
		{"dir/Straße", "dir/STRASSE2"}, // not equal: sanity row below
		{"caf\u00e9", "cafe\u0301"},    // NFC vs NFD spelled the same after NFC
		{"Ω", "ω"},
	} {
		w := &walker{rootH: rh, ignore: &ignoreStore{}, tree: &Tree{Local: map[string]string{}, Src: map[string]Source{}}, folded: map[string]string{}, warned: map[string]bool{}, opts: WalkOptions{MaxFileSize: 1 << 20, GOOS: "linux"}}
		w.add(f, "f", NFC(tc.a), st)
		w.add(f, "f", NFC(tc.b), st)
		collide := len(w.probs) == 1
		want := tc.b != "dir/STRASSE2"
		if collide != want {
			t.Errorf("%q vs %q: collision=%v want %v (%v)", tc.a, tc.b, collide, want, w.probs)
		}
	}
}

func TestNFC(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                    "plain",
		"cafe\u0301":               "caf\u00e9",
		"n\u0303":                  "\u00f1",
		"\u304B\u3099":             "\u304C",
		"\u1112\u1161\u11AB":       "\uD55C",
		"e\u0323\u0302":            "\u1EC7",
		"A\u030A":                  "\u00C5",
		"x\u0301":                  "x\u0301", // no precomposed form
		"\u00e9":                   "\u00e9",
		"\u0438\u0306":             "\u0439",
		"\u1112\u1161":             "\uD558",
		"\u1100\u1161\u11A8\u11A8": "\uAC01\u11A8",
	} {
		if got := NFC(in); got != want {
			t.Errorf("NFC(%+q)=%+q want %+q", in, got, want)
		}
	}
}

func TestSymlinkTarget(t *testing.T) {
	for _, tc := range []struct {
		dir, target string
		ok          bool
	}{
		{"a", "b.txt", true}, {"a/b", "../c", true}, {"a", "../../x", false}, {".", "../x", false},
		{"a", "/etc/passwd", false}, {"a", `C:\x`, false}, {"a", "", false}, {"a", `sub\f`, true}, {"a", "..", true},
	} {
		if _, ok := symlinkTarget(tc.dir, tc.target); ok != tc.ok {
			t.Errorf("symlinkTarget(%q,%q)=%v", tc.dir, tc.target, ok)
		}
	}
}

func TestSymlinksInTree(t *testing.T) {
	root := t.TempDir()
	write(t, root, "real.txt", "x")
	if err := os.Symlink("real.txt", filepath.Join(root, "ok")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(root, "abs"))
	_ = os.Symlink("../outside", filepath.Join(root, "esc"))
	var warns []string
	tr, err := BuildTree(root, "", WalkOptions{Warn: func(s string) { warns = append(warns, s) }})
	if err != nil {
		t.Fatal(err)
	}
	var link *wire.Entry
	for i, e := range tr.Entries {
		if e.Path == "ok" {
			link = &tr.Entries[i]
		}
		if e.Path == "abs" || e.Path == "esc" {
			t.Fatalf("unsafe link sent: %+v", e)
		}
	}
	if link == nil || link.Kind != wire.KindSymlink || link.Target != "real.txt" {
		t.Fatalf("link entry %+v", link)
	}
	if len(warns) != 2 {
		t.Fatalf("warnings %v", warns)
	}
}

func TestBuildUploadTree(t *testing.T) {
	root := t.TempDir()
	f := write(t, root, "one.txt", "1")
	write(t, root, "d/two.txt", "2")
	write(t, root, "d/.gitignore", "*")
	write(t, root, "d/.git/x", "kept? no: .git is always skipped")
	tr, err := BuildUploadTree([]string{f, filepath.Join(root, "d")}, "sub", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths(tr), ","); got != "sub/d/.gitignore,sub/d/two.txt,sub/one.txt" {
		t.Fatal(got)
	}
	if _, err := BuildUploadTree([]string{filepath.Join(root, "missing")}, "", WalkOptions{}); err == nil {
		t.Fatal("missing path accepted")
	}
	// Two uploads with the same base name collide.
	if _, err := BuildUploadTree([]string{f, f}, "", WalkOptions{}); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestFoldKey(t *testing.T) {
	if foldKey("Hello/World") != foldKey("hELLO/wORLD") || foldKey("a") == foldKey("b") {
		t.Fatal("foldKey")
	}
}
