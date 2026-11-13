package onboard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"time"
)

// The captured image archive (contract 1.5, addendum D-1/D-5): a
// docker-save tar holding
//
//	layer.tar.gz        the single layer, gzip (parallel members, level 1)
//	<config hex>.json   the image config (diff_ids = sha256 of the layer tar)
//	manifest.json       [{Config, RepoTags: [ref], Layers, LayerSources}]
//
// in that order: the digests are known only once the layer has been
// written. LayerSources carries the layer's digest and size so the agent
// (go-containerregistry tarball.Image) builds the manifest without hashing
// the layer again; its own copy of the layer is still checked against that
// digest.
//
// A tar entry needs its size before its data. When w is a seekable file
// the layer header is written as a placeholder and patched afterwards
// (one pass over the system). Otherwise (the raw --stage writer, which
// hashes what it is given in order) the layer is produced twice: a sizing
// pass into a counter, then the real pass into a reservation of the sized
// bytes plus captureSlack, padded with empty gzip members.

// CaptureLayerName is the layer's file name in the archive.
const CaptureLayerName = "layer.tar.gz"

// Media type of the layer in LayerSources (docker schema 2, gzip).
const dockerLayerGzip = "application/vnd.docker.image.rootfs.diff.tar.gzip"

// pgzBlock is the uncompressed size of one gzip member.
const pgzBlock = 1 << 20

// captureSlack is the room kept beyond the sizing pass for files that
// change between the two passes.
var captureSlack = func(sized int64) int64 { return sized/100 + 32*MiB }

// errCaptureGrew is the refusal when the system changed too much between
// the sizing pass and the capture.
var errCaptureGrew = errors.New("the system changed too much while it was captured (the layer outgrew the room sized for it); stop busy services with --capture-stop and try again")

// layerFunc writes the uncompressed layer tar to w. final is false for the
// sizing pass: nothing may be recorded in the kit then.
type layerFunc func(ctx context.Context, w io.Writer, final bool) error

// archiveResult are the archive's digests and sizes.
type archiveResult struct {
	DiffID        string // sha256:<hex> of the uncompressed layer tar
	LayerDigest   string // sha256:<hex> of layer.tar.gz as stored
	LayerSize     int64  // bytes of layer.tar.gz as stored
	UnpackedBytes int64  // bytes of the uncompressed layer tar
	ConfigDigest  string // sha256:<hex> of the config (the image id)
	Bytes         int64  // archive bytes written
}

// writeSeekerAt is a destination whose layer header can be patched.
type writeSeekerAt interface {
	io.WriterAt
	io.Seeker
}

// writeImageArchive writes the archive of the layer produced by layer.
// config renders the image config for the layer's diff id.
func writeImageArchive(ctx context.Context, w io.Writer, layer layerFunc, config func(diffID string) ([]byte, error), ref string, mt time.Time) (archiveResult, error) {
	var res archiveResult
	cw := &countWriter{w: w}
	mt = mt.UTC().Truncate(time.Second)
	diff, dig := sha256.New(), sha256.New()
	unpacked := &countWriter{w: diff}

	var err error
	if ws, ok := w.(writeSeekerAt); ok {
		if off, serr := ws.Seek(0, io.SeekCurrent); serr == nil {
			err = writeLayerPatched(ctx, cw, ws, off, layer, unpacked, dig, &res, mt)
		} else {
			err = writeLayerReserved(ctx, cw, layer, unpacked, dig, &res, mt)
		}
	} else {
		err = writeLayerReserved(ctx, cw, layer, unpacked, dig, &res, mt)
	}
	if err != nil {
		return res, err
	}
	if err := padBlock(cw); err != nil {
		return res, err
	}
	res.DiffID = "sha256:" + hex.EncodeToString(diff.Sum(nil))
	res.UnpackedBytes = unpacked.n
	res.LayerDigest = "sha256:" + hex.EncodeToString(dig.Sum(nil))

	cfg, err := config(res.DiffID)
	if err != nil {
		return res, err
	}
	cs := sha256.Sum256(cfg)
	cfgHex := hex.EncodeToString(cs[:])
	res.ConfigDigest = "sha256:" + cfgHex
	man, err := json.Marshal([]archiveManifest{{
		Config: cfgHex + ".json", RepoTags: []string{ref}, Layers: []string{CaptureLayerName},
		LayerSources: map[string]archiveDescriptor{res.DiffID: {MediaType: dockerLayerGzip, Size: res.LayerSize, Digest: res.LayerDigest}},
	}})
	if err != nil {
		return res, err
	}
	tw := tar.NewWriter(cw)
	if err := tarFile(tw, cfgHex+".json", 0o644, mt, cfg); err != nil {
		return res, err
	}
	if err := tarFile(tw, "manifest.json", 0o644, mt, man); err != nil {
		return res, err
	}
	if err := tw.Close(); err != nil {
		return res, err
	}
	res.Bytes = cw.n
	return res, nil
}

// archiveManifest is one manifest.json entry (docker save).
type archiveManifest struct {
	Config       string
	RepoTags     []string
	Layers       []string
	LayerSources map[string]archiveDescriptor `json:",omitempty"`
}

type archiveDescriptor struct {
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
}

// writeLayerPatched streams the layer once and patches its header.
func writeLayerPatched(ctx context.Context, cw *countWriter, ws io.WriterAt, base int64, layer layerFunc, unpacked io.Writer, dig hash.Hash, res *archiveResult, mt time.Time) error {
	hdrAt := base + cw.n
	ph, err := layerHeader(0, mt)
	if err != nil {
		return err
	}
	if _, err := cw.Write(ph); err != nil {
		return err
	}
	stored := &countWriter{w: io.MultiWriter(dig, cw)}
	if err := runLayer(ctx, layer, true, unpacked, stored); err != nil {
		return err
	}
	res.LayerSize = stored.n
	h, err := layerHeader(stored.n, mt)
	if err != nil {
		return err
	}
	_, err = ws.WriteAt(h, hdrAt)
	return err
}

// writeLayerReserved sizes the layer in a first pass, then writes it into
// that size plus captureSlack, padded with empty gzip members.
func writeLayerReserved(ctx context.Context, cw *countWriter, layer layerFunc, unpacked io.Writer, dig hash.Hash, res *archiveResult, mt time.Time) error {
	sized := &countWriter{w: io.Discard}
	if err := runLayer(ctx, layer, false, io.Discard, sized); err != nil {
		return err
	}
	reserve := sized.n + captureSlack(sized.n)
	h, err := layerHeader(reserve, mt)
	if err != nil {
		return err
	}
	if _, err := cw.Write(h); err != nil {
		return err
	}
	lim := &limitWriter{w: io.MultiWriter(dig, cw), left: reserve}
	if err := runLayer(ctx, layer, true, unpacked, lim); err != nil {
		if lim.over {
			return errCaptureGrew
		}
		return err
	}
	if err := writeGzipFiller(lim, lim.left); err != nil {
		return err
	}
	res.LayerSize = reserve
	return nil
}

// runLayer compresses one pass of the layer into stored; unpacked sees
// the uncompressed bytes.
func runLayer(ctx context.Context, layer layerFunc, final bool, unpacked, stored io.Writer) error {
	gz := newPGzipWriter(stored, 0)
	err := layer(ctx, io.MultiWriter(unpacked, gz), final)
	if cerr := gz.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ctx.Err()
	}
	return err
}

// layerHeader is the 512-byte GNU tar header of the layer entry (base-256
// size when it needs it, so the header length never depends on the size).
func layerHeader(size int64, mt time.Time) ([]byte, error) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: CaptureLayerName, Mode: 0o644, Size: size, ModTime: mt, Format: tar.FormatGNU}); err != nil {
		return nil, err
	}
	if b.Len() != 512 {
		return nil, fmt.Errorf("internal: layer header of %d bytes", b.Len())
	}
	return b.Bytes(), nil
}

func padBlock(cw *countWriter) error {
	if r := cw.n % 512; r != 0 {
		_, err := cw.Write(make([]byte, 512-r))
		return err
	}
	return nil
}

// limitWriter refuses to write past left bytes.
type limitWriter struct {
	w    io.Writer
	left int64
	over bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		l.over = true
		return 0, errCaptureGrew
	}
	n, err := l.w.Write(p)
	l.left -= int64(n)
	return n, err
}

// ---- gzip filler ----

// Smallest gzip members: 20 bytes without FEXTRA, 22+n with n bytes of
// FEXTRA (n <= 65535). Every member decompresses to nothing; gzip readers
// (stdlib, klauspost) read concatenated members as one stream.
const (
	gzipEmptyMember = 20
	gzipExtraMember = 22
	gzipMaxMember   = gzipExtraMember + 0xffff
)

// writeGzipFiller writes exactly n bytes of empty gzip members.
func writeGzipFiller(w io.Writer, n int64) error {
	switch {
	case n == 0:
		return nil
	case n == gzipEmptyMember:
		_, err := w.Write(gzipMember(-1))
		return err
	case n < gzipExtraMember:
		return errCaptureGrew // the layer came within 21 bytes of its room: rerun
	}
	for n > 0 {
		m := n
		if m > gzipMaxMember {
			m = min(gzipMaxMember, n-gzipExtraMember)
		}
		if _, err := w.Write(gzipMember(int(m - gzipExtraMember))); err != nil {
			return err
		}
		n -= m
	}
	return nil
}

// gzipMember is an empty gzip member with extra bytes of FEXTRA, or none
// for extra < 0.
func gzipMember(extra int) []byte {
	b := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}
	if extra >= 0 {
		b[3] = 4                                               // FEXTRA
		b = binary.LittleEndian.AppendUint16(b, uint16(extra)) // #nosec G115 -- extra <= 0xffff by construction
		b = append(b, make([]byte, extra)...)
	}
	// Final empty fixed-Huffman block, CRC32 0, ISIZE 0.
	return append(b, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0)
}

// ---- parallel gzip ----

// pgzipWriter compresses pgzBlock-sized blocks into independent gzip
// members on several goroutines and writes them in order. The output only
// depends on the input bytes (not on the Write boundaries).
type pgzipWriter struct {
	w       io.Writer
	buf     []byte
	jobs    chan pgzJob
	pending []chan pgzOut
	workers int
	any     bool
	err     error
	closed  bool
}

type pgzJob struct {
	data []byte
	out  chan pgzOut
}

type pgzOut struct {
	b   []byte
	err error
}

func newPGzipWriter(w io.Writer, workers int) *pgzipWriter {
	if workers <= 0 {
		workers = min(runtime.GOMAXPROCS(0), 16)
	}
	z := &pgzipWriter{w: w, buf: make([]byte, 0, pgzBlock), jobs: make(chan pgzJob), workers: workers}
	for range workers {
		go pgzWorker(z.jobs)
	}
	return z
}

func pgzWorker(jobs <-chan pgzJob) {
	var out bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed) // a valid level never fails
	for j := range jobs {
		out.Reset()
		gz.Reset(&out)
		_, err := gz.Write(j.data)
		if cerr := gz.Close(); err == nil {
			err = cerr
		}
		j.out <- pgzOut{b: bytes.Clone(out.Bytes()), err: err}
	}
}

func (z *pgzipWriter) Write(p []byte) (int, error) {
	if z.err != nil {
		return 0, z.err
	}
	n := len(p)
	for len(p) > 0 {
		k := copy(z.buf[len(z.buf):cap(z.buf)], p)
		z.buf = z.buf[:len(z.buf)+k]
		p = p[k:]
		if len(z.buf) == cap(z.buf) {
			if err := z.submit(); err != nil {
				return n - len(p), err
			}
		}
	}
	return n, nil
}

func (z *pgzipWriter) submit() error {
	ch := make(chan pgzOut, 1)
	z.jobs <- pgzJob{data: z.buf, out: ch}
	z.any = true
	z.pending = append(z.pending, ch)
	z.buf = make([]byte, 0, pgzBlock)
	for len(z.pending) >= z.workers {
		if err := z.drainOne(); err != nil {
			return err
		}
	}
	return nil
}

func (z *pgzipWriter) drainOne() error {
	r := <-z.pending[0]
	z.pending = z.pending[1:]
	if z.err != nil {
		return z.err
	}
	if r.err != nil {
		z.err = r.err
		return r.err
	}
	if _, err := z.w.Write(r.b); err != nil {
		z.err = err
		return err
	}
	return nil
}

// Close compresses what is buffered, writes every member and stops the
// workers. It always waits for the workers, also after an error.
func (z *pgzipWriter) Close() error {
	if z.closed {
		return z.err
	}
	z.closed = true
	if z.err == nil && (len(z.buf) > 0 || !z.any) {
		_ = z.submit()
	}
	for len(z.pending) > 0 {
		_ = z.drainOne()
	}
	close(z.jobs)
	return z.err
}
