package desired

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	"github.com/fxamacker/cbor/v2"
)

// Config approval content (customer-held control, class config).
//
// The device must compute what an organisation approved from the bundle
// bytes it received, with the same result on any library version, so the
// content is never taken from the Bundle struct (an older decoder drops keys
// it does not know). ApprovalView decodes the bundle CBOR generically, keeps
// every key, removes the fixed paths below and re-encodes core deterministic
// CBOR. ApprovalContent is sha256(ApprovalDomain || ApprovalView), the
// orgcontrol.Query.ContentHash of a config item.
//
// Removed paths (integer keys of Bundle and its sections; every other key,
// known or not, at any depth, stays):
//
//	path        field                              why
//	1           Bundle.Generation                  delivery order, not content
//	2           Bundle.Revision                    backend's own hash (struct based)
//	3           Bundle.RenderedAt                  time of rendering
//	9           Bundle.Secrets                     secret content (C6); bound by 8 SecretRefs sha256
//	10          Bundle.Source                      where it came from
//	11          Bundle.Sections                    backend's own hashes
//	4.13        Workload.Auth                      registry credentials in clear, refreshed per send
//	4.15        Workload.StageOnly                 per push
//	4.17        Workload.SecretFiles               secret content; bound by 8 SecretRefs
//	13.5        Services.StageOnly                 per push
//	13.11       Services.SecretFiles               secret content; bound by 8 SecretRefs
//	13.6.*.8    Services.Services[i].Auth          registry credentials in clear, refreshed per send
//
// SecretsPending is a PullReply field, not part of the bundle. Service has no
// StageOnly or SecretFiles of its own.
//
// Credential-like fields kept (they are configuration the organisation
// decides, stable between sends; the view goes only to the customer's own
// signer): 5.2.*.2 Network.ClientNetworks[i].PSK and 5.1.*.4.4.2 access
// point PSK (which network the device joins or offers), 4.4 and 13.6.*.4
// environment values, 13.13 ConfigFiles content, mount and NFS options,
// proxy server URLs, 7.8 SSH keys.
//
// Strictness: input at most MaxApprovalBundleSize bytes; one CBOR map with
// no trailing bytes; duplicate map keys, indefinite lengths and tags refused;
// nesting at most 32; map keys must be integers or text (any other key is
// refused: two NaN float keys, for one, would collapse into a duplicate on
// re-encoding); floats as values keep their value and take the shortest
// exact width on re-encoding; undefined re-encodes as null.

// ApprovalDomain prefixes the view in ApprovalContent.
const ApprovalDomain = "admiral-config-content/v1\n"

// MaxApprovalBundleSize bounds the bundle given to ApprovalView.
const MaxApprovalBundleSize = 4 << 20

// ErrApprovalBundle wraps every ApprovalView error.
var ErrApprovalBundle = errors.New("desired: bundle not usable for approval")

var (
	approvalDec = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:        cbor.DupMapKeyEnforcedAPF,
			IndefLength:      cbor.IndefLengthForbidden,
			TagsMd:           cbor.TagsForbidden,
			MaxNestedLevels:  32,
			MaxArrayElements: 1 << 16,
			MaxMapPairs:      1 << 16,
			DefaultMapType:   reflect.TypeOf(map[any]any(nil)),
			UTF8:             cbor.UTF8RejectInvalid,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
	approvalEnc = func() cbor.EncMode {
		m, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// approvalDrop lists the removed paths: top-level keys, then keys inside
// one section.
var (
	approvalDropTop      = []uint64{1, 2, 3, 9, 10, 11}
	approvalDropWorkload = []uint64{13, 15, 17} // under key 4
	approvalDropServices = []uint64{5, 11}      // under key 13
	approvalDropService  = []uint64{8}          // under 13.6[i]
)

// ApprovalView returns the bundle's approved content: core deterministic
// CBOR of the bundle map without the removed paths (see the table above).
// This is what a signer shows and what ApprovalContent hashes.
func ApprovalView(bundle []byte) ([]byte, error) {
	if len(bundle) == 0 || len(bundle) > MaxApprovalBundleSize {
		return nil, fmt.Errorf("%w: size %d", ErrApprovalBundle, len(bundle))
	}
	var v any
	if err := approvalDec.Unmarshal(bundle, &v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApprovalBundle, err)
	}
	top, ok := v.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("%w: not a map", ErrApprovalBundle)
	}
	if err := checkKeys(top); err != nil {
		return nil, err
	}
	drop(top, approvalDropTop)
	if w, ok := top[uint64(4)].(map[any]any); ok {
		drop(w, approvalDropWorkload)
	}
	if s, ok := top[uint64(13)].(map[any]any); ok {
		drop(s, approvalDropServices)
		if list, ok := s[uint64(6)].([]any); ok {
			for _, svc := range list {
				if m, ok := svc.(map[any]any); ok {
					drop(m, approvalDropService)
				}
			}
		}
	}
	b, err := approvalEnc.Marshal(top)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApprovalBundle, err)
	}
	return b, nil
}

// checkKeys refuses map keys other than integers and text anywhere in v.
// The decoder bounds the depth.
func checkKeys(v any) error {
	switch x := v.(type) {
	case map[any]any:
		for k, val := range x {
			switch k.(type) {
			case uint64, int64, string:
			default:
				return fmt.Errorf("%w: map key of type %T", ErrApprovalBundle, k)
			}
			if err := checkKeys(val); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := checkKeys(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func drop(m map[any]any, keys []uint64) {
	for _, k := range keys {
		delete(m, k)
	}
}

// ApprovalContent is sha256(ApprovalDomain || ApprovalView(bundle)).
func ApprovalContent(bundle []byte) ([32]byte, error) {
	view, err := ApprovalView(bundle)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(ApprovalDomain))
	h.Write(view)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}
