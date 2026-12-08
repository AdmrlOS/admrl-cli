package cli

// admrl approve, class trust (specs/customer-held-control.md C-D27): the
// item's bytes are orgcontrol.TrustView of an onboard or renew reply, the
// trust material a device takes from Admiral (hub URLs, endpoints, access
// keys, EdgeWire issuer keys and trust roots). The CLI checks that the bytes
// are a canonical view, computes the content with the core helper and lists
// every entry in words. This machine keeps the last trust content it
// approved per device beside the journal, so a signer sees what changed and
// 'approve watch' can sign a re-ask of the same content alone.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

const kindTrust = "trust"

// trustSubjects are the replies a trust item comes from.
var trustSubjects = []string{"device-auth/v2/onboard", "device-auth/v2/renew"}

// trustNote is said with every trust item.
const trustNote = "the device asks for this approval again about every 10 minutes and keeps the trust material it holds until then"

// trustInfo is a checked trust item: its view and, once compared with this
// machine's baseline, whether it is the same content.
type trustInfo struct {
	view    []byte
	entries []string
	// base is "first" (none approved here for the device), "same" or
	// "changed"; "" until compared.
	base string
}

// checkTrust checks a trust item (class trust).
func checkTrust(ci *checkedItem) {
	v := ci.v
	bad := func(f string, a ...any) { ci.problems = append(ci.problems, fmt.Sprintf(f, a...)) }
	if !slices.Contains(trustSubjects, v.Subject) {
		bad("the API names subject %q, which is not an onboard or renew reply", v.Subject)
	}
	if v.SubjectClass != core.SubjectOnboard {
		bad("the API says subject class %q; trust content is subject class %s", v.SubjectClass, core.SubjectOnboard)
	}
	if v.Kind != kindTrust {
		bad("the API says kind %q; trust content is kind %s", v.Kind, kindTrust)
	}
	if !uuidRe.MatchString(v.DeviceID) {
		bad("the API names device %q, which is not a device id", v.DeviceID)
	}
	view, err := core.TrustView(v.Bytes)
	if err != nil {
		bad("the bytes are not trust content: %v", err)
		return
	}
	if !bytes.Equal(view, v.Bytes) {
		bad("the bytes are not a canonical trust view (removed keys present or not core deterministic CBOR)")
		return
	}
	if ci.content, err = core.TrustContent(v.Bytes); err != nil {
		bad("trust content: %v", err)
		return
	}
	ci.trust = &trustInfo{view: view, entries: trustEntries(view)}
	ci.op = "trust"
	ci.lines = append([]string{"trust material Admiral gives the device in its onboard and renew replies " +
		"(transport credentials, the device's own identity, update selection, root-signed material and short-lived certificates are not part of what is approved)"},
		ci.trust.entries...)
	ci.lines = append(ci.lines, trustNote)
	var full any
	if cbor.Unmarshal(view, &full) == nil {
		ci.full = jsonable(full)
	}
	ci.leafCheck()
}

// trustEntries lists every entry of a trust view in words, sorted: hub URLs
// in full, keys and certificates by type and a short sha256 fingerprint.
func trustEntries(view []byte) []string {
	var top map[any]any
	if err := cbor.Unmarshal(view, &top); err != nil {
		return []string{"not shown: " + err.Error()}
	}
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	for _, e := range pairs(top) {
		k, val := e.k, e.v
		switch k {
		case "hub_urls":
			for _, u := range asList(val) {
				add("hub URL %s", textOf(u))
			}
		case "endpoints":
			m, _ := val.(map[any]any)
			for _, p := range pairs(m) {
				for _, u := range asList(p.v) {
					add("hub endpoint %s %s", p.k, textOf(u))
				}
			}
		case "access_keys":
			for _, x := range asList(val) {
				add("access key (Bluetooth access, WebAssembly module signing) %s", keyEntry(x))
			}
		case "edgewire_trust":
			for _, x := range asList(val) {
				add("EdgeWire grant issuer key %s", keyEntry(x))
			}
		case "edgewire_trust_bundle":
			m, _ := val.(map[any]any)
			for _, p := range pairs(m) {
				switch p.k {
				case "root_kids":
					for _, r := range asList(p.v) {
						add("EdgeWire trust root %s", textOf(r))
					}
				case "legacy":
					for _, x := range asList(p.v) {
						add("EdgeWire issuer key, trusted directly %s", keyEntry(x))
					}
				default:
					add("EdgeWire trust bundle %s: %s", p.k, opaque(p.v))
				}
			}
		case core.SealKeyField:
			add("device seal key (opens the secret files sealed for it) sha256 %s", keyFPOf(val))
		default:
			add("%s (not known to this admrl): %s", k, opaque(val))
		}
	}
	return out
}

// keyEntry describes one key or certificate entry (a map with a kid).
func keyEntry(x any) string {
	m, ok := x.(map[any]any)
	if !ok {
		return opaque(x)
	}
	if body, ok := m["body"].([]byte); ok { // a signed object: a certificate
		var b map[any]any
		desc := "certificate"
		if cbor.Unmarshal(body, &b) == nil {
			desc += " for " + orNone(textOf(b["kid"]))
			if s := textOf(b["scope"]); s != "" {
				desc += " scope " + s
			}
			if exp, ok := b["exp"].(uint64); ok {
				desc += " until " + time.Unix(int64(min(exp, 1<<62)), 0).UTC().Format(time.RFC3339) // #nosec G115 -- capped
			}
		}
		return fmt.Sprintf("%s, signed by %s, sha256 %s", desc, orNone(textOf(m["kid"])), fp(body))
	}
	parts := []string{orNone(textOf(m["kid"]))}
	for _, f := range []string{"scope", "role"} {
		if s := textOf(m[f]); s != "" {
			parts = append(parts, f+" "+s)
		}
	}
	if na, ok := m["not_after"].(uint64); ok && na > 0 {
		parts = append(parts, "until "+time.Unix(int64(min(na, 1<<62)), 0).UTC().Format(time.RFC3339)) // #nosec G115 -- capped
	}
	for _, p := range pairs(m) {
		switch p.k {
		case "kid", "scope", "role", "not_after":
		case "keys":
			for _, kx := range asList(p.v) {
				km, _ := kx.(map[any]any)
				parts = append(parts, orDefault(textOf(km["alg"]), "key")+" sha256 "+keyFPOf(km["key"]))
			}
		default:
			parts = append(parts, p.k+" sha256 "+keyFPOf(p.v))
		}
	}
	return strings.Join(parts, ", ")
}

// keyFPOf is the short fingerprint of a public key as carried: bytes, or
// text in base64 (the key bytes are hashed), or other text as it is.
func keyFPOf(v any) string {
	switch x := v.(type) {
	case []byte:
		return fp(x)
	case string:
		for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
			if b, err := enc.DecodeString(x); err == nil && len(b) > 0 {
				return fp(b)
			}
		}
		return fp([]byte(x))
	}
	return opaque(v)
}

// opaque is a value this outline does not know: its CBOR's fingerprint.
func opaque(v any) string {
	b, err := cborDet.Marshal(v)
	if err != nil {
		return "not shown"
	}
	return "sha256 " + fp(b)
}

func fp(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func textOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

type pair struct {
	k string
	v any
}

// pairs are the entries of m with their keys as text, sorted by key.
func pairs(m map[any]any) []pair {
	out := make([]pair, 0, len(m))
	for k, v := range m {
		out = append(out, pair{fmt.Sprint(k), v})
	}
	slices.SortFunc(out, func(a, b pair) int { return strings.Compare(a.k, b.k) })
	return out
}

// ---- the baseline: the last trust content approved here, per device ----

// trustBaselinePath is <keys>/journal/<org>/<name>.trust/<device>.cbor.
func trustBaselinePath(keys, ctl, dev string) string {
	return filepath.Join(strings.TrimSuffix(journalPath(keys, ctl), ".jsonl")+".trust", strings.ToLower(dev)+".cbor")
}

// trustBaseline is the trust view this machine last approved for dev (nil
// when none).
func trustBaseline(keys, ctl, dev string) ([]byte, error) {
	b, err := readCapped(trustBaselinePath(keys, ctl, dev), core.MaxTrustReplySize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		if again, verr := core.TrustView(b); verr != nil || !bytes.Equal(again, b) {
			err = errors.New("not a trust view")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the trust baseline %s is damaged (%v): it records the trust content this machine approved; repair or remove it knowingly", trustBaselinePath(keys, ctl, dev), err)
	}
	return b, nil
}

// compareTrust sets ci.trust.base from this machine's baseline and returns
// the lines that say what changed.
func compareTrust(keys, ctl string, ci *checkedItem) ([]string, error) {
	if ci.trust == nil {
		return nil, nil
	}
	old, err := trustBaseline(keys, ctl, ci.v.DeviceID)
	if err != nil {
		return nil, err
	}
	switch {
	case old == nil:
		ci.trust.base = "first"
		return []string{"earlier trust: none approved on this machine for this device: first approval for this device"}, nil
	case bytes.Equal(old, ci.trust.view):
		ci.trust.base = "same"
		return []string{"earlier trust: the same content as the last one this machine approved for this device (asked again)"}, nil
	}
	ci.trust.base = "changed"
	before := trustEntries(old)
	out := []string{"earlier trust: changes since the last one this machine approved for this device (- earlier, + this one):"}
	for _, l := range before {
		if !slices.Contains(ci.trust.entries, l) {
			out = append(out, "  - "+l)
		}
	}
	for _, l := range ci.trust.entries {
		if !slices.Contains(before, l) {
			out = append(out, "  + "+l)
		}
	}
	return out, nil
}

// recordTrust keeps the trust items of cis as the baseline of their
// devices: called after signing and before the approval leaves.
func recordTrust(keys, ctl string, cis []*checkedItem) error {
	for _, ci := range cis {
		if ci.trust == nil {
			continue
		}
		p := trustBaselinePath(keys, ctl, ci.v.DeviceID)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := replaceFile(p, ci.trust.view, 0o600); err != nil {
			return fmt.Errorf("trust baseline: %w", err)
		}
	}
	return nil
}

// recordSigned records what signing cis changes on this machine: the
// release floor and the trust baselines.
func recordSigned(keys, ctl string, now time.Time, cis []*checkedItem) error {
	if err := recordReleases(keys, ctl, now, cis); err != nil {
		return err
	}
	return recordTrust(keys, ctl, cis)
}

// localLines adds what this machine knows to a checked item: for a trust
// item the comparison with the last trust content approved here, for a
// session item the grant's time left.
func localLines(keys, ctl string, ci *checkedItem, now time.Time) {
	if !ci.ok() {
		return
	}
	if ci.trust != nil {
		l, err := compareTrust(keys, ctl, ci)
		if err != nil {
			ci.refusal = err.Error()
			return
		}
		ci.lines = append(ci.lines, l...)
	}
	if ci.session != nil {
		ci.lines = append(ci.lines, "grant time left: "+ci.session.timeLeft(now))
	}
}
