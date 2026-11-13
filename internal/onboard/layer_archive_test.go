package onboard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// parsedArchive is a docker-save archive read back the way
// go-containerregistry's tarball package reads it.
type parsedArchive struct {
	files    map[string][]byte
	order    []string
	manifest []archiveManifest
	config   imageConfigFile
	cfgName  string
	layer    []byte // as stored
	unpacked []byte // decompressed layer tar
}

func parseArchive(t *testing.T, b []byte) *parsedArchive {
	t.Helper()
	pa := &parsedArchive{files: map[string][]byte{}}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("archive: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		pa.files[h.Name] = data
		pa.order = append(pa.order, h.Name)
	}
	if err := json.Unmarshal(pa.files["manifest.json"], &pa.manifest); err != nil || len(pa.manifest) != 1 {
		t.Fatalf("manifest.json: %v %s", err, pa.files["manifest.json"])
	}
	m := pa.manifest[0]
	pa.cfgName = m.Config
	if err := json.Unmarshal(pa.files[m.Config], &pa.config); err != nil {
		t.Fatalf("config %s: %v", m.Config, err)
	}
	if len(m.Layers) != 1 {
		t.Fatalf("layers %v", m.Layers)
	}
	pa.layer = pa.files[m.Layers[0]]
	zr, err := gzip.NewReader(bytes.NewReader(pa.layer))
	if err != nil {
		t.Fatal(err)
	}
	if pa.unpacked, err = io.ReadAll(zr); err != nil {
		t.Fatalf("layer gzip: %v", err)
	}
	return pa
}

// check verifies every digest and size the agent relies on.
func (pa *parsedArchive) check(t *testing.T, ref string, res archiveResult) {
	t.Helper()
	m := pa.manifest[0]
	if len(m.RepoTags) != 1 || m.RepoTags[0] != ref {
		t.Fatalf("repo tags %v, want %s", m.RepoTags, ref)
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	if sum(pa.files[pa.cfgName]) != res.ConfigDigest || pa.cfgName != strings.TrimPrefix(res.ConfigDigest, "sha256:")+".json" {
		t.Fatalf("config digest %s, name %s", res.ConfigDigest, pa.cfgName)
	}
	if len(pa.config.RootFS.DiffIDs) != 1 || pa.config.RootFS.DiffIDs[0] != sum(pa.unpacked) || res.DiffID != sum(pa.unpacked) {
		t.Fatalf("diff ids %v, layer %s, result %s", pa.config.RootFS.DiffIDs, sum(pa.unpacked), res.DiffID)
	}
	if res.UnpackedBytes != int64(len(pa.unpacked)) {
		t.Fatalf("unpacked %d, layer tar %d", res.UnpackedBytes, len(pa.unpacked))
	}
	src, ok := m.LayerSources[res.DiffID]
	if !ok || src.Digest != sum(pa.layer) || src.Size != int64(len(pa.layer)) || src.MediaType != dockerLayerGzip ||
		res.LayerDigest != src.Digest || res.LayerSize != src.Size {
		t.Fatalf("layer source %+v, stored %s %d", src, sum(pa.layer), len(pa.layer))
	}
	if pa.order[0] != CaptureLayerName || pa.order[len(pa.order)-1] != "manifest.json" {
		t.Fatalf("entry order %v", pa.order)
	}
}

// layerTar returns a layerFunc writing a small tar; grow adds bytes in the
// final pass (a system that changed between the passes).
func layerTar(files map[string]string, grow int) layerFunc {
	return func(ctx context.Context, w io.Writer, final bool) error {
		tw := tar.NewWriter(w)
		for _, n := range sortedKeys(files) {
			body := files[n]
			if final && grow > 0 {
				body += randomText(grow)
			}
			if err := tarFile(tw, n, 0o644, time.Unix(1, 0), []byte(body)); err != nil {
				return err
			}
		}
		return tw.Close()
	}
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func randomText(n int) string {
	b := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(b) // #nosec G404 -- test data
	return hex.EncodeToString(b)[:n]
}

func testMeta() captureMeta {
	return captureMeta{Arch: "amd64", Created: time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC), Systemd: true,
		Env: []string{"container=admrl"}, Hostname: "edge-07", OSRelease: "Ubuntu 24.04.1 LTS", Kernel: "6.8.0-1", CaptureID: "edge-07-20261105-abc123", HistoryMsg: "test"}
}

// pipeOnly hides *os.File's Seek and WriteAt.
type pipeOnly struct{ w io.Writer }

func (p pipeOnly) Write(b []byte) (int, error) { return p.w.Write(b) }

func TestImageArchiveRoundTrip(t *testing.T) {
	const ref = "admrl.local/pre-admiral:edge-07-20261105"
	big := strings.Repeat("compressible line\n", 200000) + randomText(3<<20)
	files := map[string]string{"etc/hostname": "edge-07\n", "srv/big": big}
	meta := testMeta()

	old := captureSlack
	captureSlack = func(int64) int64 { return 70000 } // one full and one small filler member
	t.Cleanup(func() { captureSlack = old })

	t.Run("seekable file, one pass", func(t *testing.T) {
		f, err := os.Create(filepath.Join(t.TempDir(), "capture.tar"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		passes := 0
		layer := func(ctx context.Context, w io.Writer, final bool) error {
			passes++
			if !final {
				t.Fatal("a seekable file needs no sizing pass")
			}
			return layerTar(files, 0)(ctx, w, final)
		}
		res, err := writeImageArchive(context.Background(), f, layer, meta.imageConfig, ref, meta.Created)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(f.Name())
		if passes != 1 || res.Bytes != int64(len(b)) || len(b)%512 != 0 {
			t.Fatalf("passes %d, bytes %d of %d", passes, res.Bytes, len(b))
		}
		pa := parseArchive(t, b)
		pa.check(t, ref, res)
		if pa.config.Architecture != "amd64" || pa.config.OS != "linux" || pa.config.Config.StopSignal != "SIGRTMIN+3" ||
			pa.config.Config.Labels[LabelCaptureID] != meta.CaptureID || pa.config.Config.Labels[LabelCapturedAt] != "2026-11-05T10:00:00Z" ||
			strings.Join(pa.config.Config.Entrypoint, " ") != "/sbin/init" {
			t.Fatalf("config %+v", pa.config)
		}
		if int64(len(pa.layer)) >= int64(len(big)) {
			t.Fatalf("layer not compressed: %d", len(pa.layer))
		}
	})

	t.Run("stream, sized then reserved", func(t *testing.T) {
		var buf bytes.Buffer
		var finals []bool
		layer := func(ctx context.Context, w io.Writer, final bool) error {
			finals = append(finals, final)
			return layerTar(files, 0)(ctx, w, final)
		}
		res, err := writeImageArchive(context.Background(), pipeOnly{&buf}, layer, meta.imageConfig, ref, meta.Created)
		if err != nil {
			t.Fatal(err)
		}
		if len(finals) != 2 || finals[0] || !finals[1] || res.Bytes != int64(buf.Len()) {
			t.Fatalf("passes %v, bytes %d of %d", finals, res.Bytes, buf.Len())
		}
		pa := parseArchive(t, buf.Bytes())
		pa.check(t, ref, res)
		// Same input, same compressed bytes: the reservation is exactly the
		// slack of filler beyond the one-pass layer.
		one := &countWriter{w: io.Discard}
		if err := runLayer(context.Background(), layerTar(files, 0), true, io.Discard, one); err != nil {
			t.Fatal(err)
		}
		if res.LayerSize != one.n+70000 {
			t.Fatalf("reserved %d, compressed %d", res.LayerSize, one.n)
		}
	})

	t.Run("grown within the slack", func(t *testing.T) {
		var buf bytes.Buffer
		res, err := writeImageArchive(context.Background(), pipeOnly{&buf}, layerTar(files, 3000), meta.imageConfig, ref, meta.Created)
		if err != nil {
			t.Fatal(err)
		}
		parseArchive(t, buf.Bytes()).check(t, ref, res)
	})

	t.Run("grown past the slack", func(t *testing.T) {
		var buf bytes.Buffer
		_, err := writeImageArchive(context.Background(), pipeOnly{&buf}, layerTar(files, 200000), meta.imageConfig, ref, meta.Created)
		if !errors.Is(err, errCaptureGrew) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := writeImageArchive(ctx, pipeOnly{io.Discard}, layerTar(files, 0), meta.imageConfig, ref, meta.Created)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("layer error", func(t *testing.T) {
		boom := errors.New("boom")
		_, err := writeImageArchive(context.Background(), pipeOnly{io.Discard}, func(context.Context, io.Writer, bool) error { return boom }, meta.imageConfig, ref, meta.Created)
		if !errors.Is(err, boom) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestGzipFillerSizes(t *testing.T) {
	payload := []byte(strings.Repeat("payload ", 1000))
	for _, n := range []int64{0, 20, 22, 23, 100, 65557, 65558, 65579, 65580, 300000} {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write(payload)
		_ = zw.Close()
		start := int64(b.Len())
		if err := writeGzipFiller(&b, n); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if int64(b.Len())-start != n {
			t.Fatalf("filler %d wrote %d", n, int64(b.Len())-start)
		}
		zr, err := gzip.NewReader(&b)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(zr)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("filler %d: %v, %d bytes", n, err, len(got))
		}
	}
	for _, n := range []int64{1, 19, 21} {
		if err := writeGzipFiller(io.Discard, n); !errors.Is(err, errCaptureGrew) {
			t.Fatalf("%d: %v", n, err)
		}
	}
}

func TestPGzipDeterministic(t *testing.T) {
	data := []byte(strings.Repeat("abc", 1<<20) + randomText(1<<20))
	enc := func(workers, chunk int) []byte {
		var b bytes.Buffer
		z := newPGzipWriter(&b, workers)
		for p := data; len(p) > 0; {
			k := min(chunk, len(p))
			if _, err := z.Write(p[:k]); err != nil {
				t.Fatal(err)
			}
			p = p[k:]
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	a, b := enc(1, 7777), enc(5, 1<<20+3)
	if !bytes.Equal(a, b) {
		t.Fatal("output depends on workers or write sizes")
	}
	zr, _ := gzip.NewReader(bytes.NewReader(a))
	got, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: %v", err)
	}
	// Empty input is still a valid gzip stream.
	var e bytes.Buffer
	z := newPGzipWriter(&e, 2)
	if err := z.Close(); err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	zr, err = gzip.NewReader(&e)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); len(got) != 0 {
		t.Fatal("empty stream not empty")
	}
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	f.after--
	return len(p), nil
}

func TestPGzipWriteError(t *testing.T) {
	z := newPGzipWriter(&failWriter{after: 1}, 2)
	var err error
	for i := 0; i < 8 && err == nil; i++ {
		_, err = z.Write([]byte(randomText(pgzBlock)))
	}
	if err == nil {
		err = z.Close()
	} else if z.Close() == nil {
		t.Fatal("close after a write error succeeded")
	}
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("got %v", err)
	}
	if _, werr := z.Write([]byte("x")); werr == nil {
		t.Fatal("write after error accepted")
	}
}

func TestLayerHeaderFixedSize(t *testing.T) {
	mt := time.Unix(1700000000, 0)
	for _, size := range []int64{0, 1, 8<<30 - 1, 8 << 30, 3 << 40} {
		h, err := layerHeader(size, mt)
		if err != nil || len(h) != 512 {
			t.Fatalf("%d: %v %d", size, err, len(h))
		}
		hdr, err := tar.NewReader(io.MultiReader(bytes.NewReader(h), zeroReader{})).Next()
		if err != nil || hdr.Size != size || hdr.Name != CaptureLayerName {
			t.Fatalf("%d: %v %+v", size, err, hdr)
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestLimitWriter(t *testing.T) {
	var b bytes.Buffer
	l := &limitWriter{w: &b, left: 4}
	if n, err := l.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := l.Write([]byte("de")); !errors.Is(err, errCaptureGrew) || !l.over || b.String() != "abc" {
		t.Fatalf("%v %q", err, b.String())
	}
}
