//go:build linux

package onboard

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// seedInstaller leaves installer.iso (and, if sum != "", its sidecar) in a
// fresh stage directory under a fake root, as an earlier run would.
func seedInstaller(t *testing.T, iso []byte, sum string) (*Host, string, string) {
	t.Helper()
	root := t.TempDir()
	h := &Host{Root: root}
	stageDir := DefaultStageDir
	dir := h.P(stageDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if iso != nil {
		if err := os.WriteFile(filepath.Join(dir, InstallerName), iso, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if sum != "" {
		if err := os.WriteFile(filepath.Join(dir, InstallerSumName), []byte(sum+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h, stageDir, dir
}

func readSum(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, InstallerSumName))
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, InstallerSumName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sidecar mode %v %v", st, err)
	}
	return strings.TrimSpace(string(b))
}

// The resume decision: only a partial of this same download (the sidecar
// names its sha256) that is not larger than it is resumed; anything else
// is emptied and the sidecar rewritten.
func TestInstallerResumeDecision(t *testing.T) {
	data, sum := payload(4096)
	_, other := payload(4097)
	for _, c := range []struct {
		name    string
		iso     []byte
		sidecar string
		want    int64
	}{
		{"match resumes", data[:1000], sum, 1000},
		{"match, complete", data, sum, 4096},
		{"match, upper-case sidecar", data[:1000], strings.ToUpper(sum), 1000},
		{"another download, same size", data, other, 0},
		{"another download, partial", data[:1000], other, 0},
		{"no sidecar (earlier CLI)", data[:1000], "", 0},
		{"larger than the download", append(append([]byte{}, data...), 1, 2, 3), sum, 0},
		{"empty", nil, "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, stageDir, dir := seedInstaller(t, c.iso, c.sidecar)
			dl := BuildDownload{SHA256: sum, Size: int64(len(data))}
			// InstallerHave (the space checks) agrees with what is resumed.
			if got := InstallerHave(h, stageDir, dl); got != c.want {
				t.Fatalf("InstallerHave %d, want %d", got, c.want)
			}
			f, err := os.OpenFile(filepath.Join(dir, InstallerName), os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			have, err := installerResume(f, dir, dl)
			if err != nil || have != c.want {
				t.Fatalf("resume from %d (%v), want %d", have, err, c.want)
			}
			if st, _ := f.Stat(); st.Size() != c.want {
				t.Fatalf("installer.iso has %d bytes, want %d", st.Size(), c.want)
			}
			if got := readSum(t, dir); !strings.EqualFold(got, sum) {
				t.Fatalf("sidecar %q, want %q", got, sum)
			}
		})
	}
}

func TestInstallerHaveNeedsMatchingSidecar(t *testing.T) {
	data, sum := payload(2048)
	_, other := payload(2049)
	h, stageDir, dir := seedInstaller(t, data[:512], sum)
	dl := BuildDownload{SHA256: sum, Size: int64(len(data))}
	if got := InstallerHave(h, stageDir, dl); got != 512 {
		t.Fatalf("matching sidecar: %d", got)
	}
	if got := InstallerHave(h, stageDir, BuildDownload{SHA256: other, Size: dl.Size}); got != 0 {
		t.Fatalf("another download: %d", got)
	}
	if got := InstallerHave(h, stageDir, BuildDownload{Size: dl.Size}); got != 0 {
		t.Fatalf("no sha: %d", got)
	}
	if got := InstallerHave(h, stageDir, BuildDownload{SHA256: sum, Size: 100}); got != 0 {
		t.Fatalf("larger than the download: %d", got)
	}
	RemoveInstaller(dir)
	for _, n := range []string{InstallerName, InstallerSumName} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s left", n)
		}
	}
	if got := InstallerHave(h, stageDir, dl); got != 0 {
		t.Fatalf("removed: %d", got)
	}
}

// fetchFixture opens installer.iso in a seeded stage directory and a
// server for data.
func fetchFixture(t *testing.T, data []byte, sum string, iso []byte, sidecar string) (*Stager, *os.File, string, *isoServer) {
	t.Helper()
	fastDownload(t)
	_, _, dir := seedInstaller(t, iso, sidecar)
	srv := &isoServer{data: data, ranges: true}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	f, err := os.OpenFile(filepath.Join(dir, InstallerName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	s := &Stager{HTTP: &http.Client{}, Download: BuildDownload{URL: hs.URL + "/iso", SHA256: sum, Size: int64(len(data))}}
	return s, f, dir, srv
}

// The live failure: an earlier session's complete installer of the same
// size (another build) is downloaded again from zero, not "resumed".
func TestFetchInstallerRestartsAnotherSessionsISO(t *testing.T) {
	data, sum := payload(64 << 10)
	stale, staleSum := payload(64<<10 + 1)
	stale = stale[:64<<10] // same size, different bytes
	s, f, dir, srv := fetchFixture(t, data, sum, stale, staleSum)
	if err := s.fetchInstaller(context.Background(), f, dir); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, InstallerName))
	if !bytes.Equal(got, data) || srv.requests.Load() != 1 || srv.gotRanges[0] != "" {
		t.Fatalf("requests %d ranges %q equal %v", srv.requests.Load(), srv.gotRanges, bytes.Equal(got, data))
	}
	if readSum(t, dir) != sum {
		t.Fatal("sidecar not rewritten")
	}
}

// A partial whose sidecar matches but whose bytes are corrupt fails the
// checksum after the resume; the download restarts once from zero.
func TestFetchInstallerRetriesOnceFromZero(t *testing.T) {
	data, sum := payload(64 << 10)
	bad := bytes.Repeat([]byte{0xee}, 10<<10)
	s, f, dir, srv := fetchFixture(t, data, sum, bad, sum)
	if err := s.fetchInstaller(context.Background(), f, dir); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, InstallerName))
	if !bytes.Equal(got, data) {
		t.Fatal("installer not the download")
	}
	if strings.Join(srv.gotRanges, ",") != "bytes=10240-," {
		t.Fatalf("ranges %q", srv.gotRanges)
	}
	// A complete corrupt file of the right size: no request for the
	// resume, one full download.
	s, f, dir, srv = fetchFixture(t, data, sum, bytes.Repeat([]byte{1}, len(data)), sum)
	if err := s.fetchInstaller(context.Background(), f, dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, InstallerName)); !bytes.Equal(got, data) || srv.requests.Load() != 1 {
		t.Fatalf("requests %d", srv.requests.Load())
	}
}

// Only once: a server whose bytes never match fails, and the installer and
// its sidecar are removed.
func TestFetchInstallerChecksumFailsAfterOneRetry(t *testing.T) {
	data, _ := payload(64 << 10)
	_, want := payload(1)
	s, f, dir, srv := fetchFixture(t, data, want, data[:1000], want)
	err := s.fetchInstaller(context.Background(), f, dir)
	if !errors.Is(err, ErrChecksum) || srv.requests.Load() != 2 {
		t.Fatalf("requests %d: %v", srv.requests.Load(), err)
	}
	for _, n := range []string{InstallerName, InstallerSumName} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s left after a checksum mismatch", n)
		}
	}
}
