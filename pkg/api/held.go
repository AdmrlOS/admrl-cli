package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// PushHeader is the header a document write answers with: what became of
// the push to the device (sent, failed, skipped, unavailable, held).
const PushHeader = "X-Admrl-Push"

// PendingHeader and PendingControlHeader name the pending item of a document
// write whose push is held: its id and the key set (control id) to approve
// it under.
const (
	PendingHeader        = "X-Admrl-Pending"
	PendingControlHeader = "X-Admrl-Pending-Control"
)

// PushRefusedHeader carries the device's reason when it refused the
// organisation approval a document write's push carried (X-Admrl-Push:
// failed).
const PushRefusedHeader = "X-Admrl-Push-Refused"

// PushRefusedError is a 2xx answer to a write that was stored but whose push
// the device refused: the approval it carried was not accepted (customer-held
// control). Raw and Do return it instead of a success.
type PushRefusedError struct {
	// Reason is the device's reason name (superseded, replayed, expired,
	// scope, approval_required, ...), as the API passes it on.
	Reason string
	// Response is the 2xx answer: the write itself was stored.
	Response *Response
}

func (p *PushRefusedError) Error() string {
	return "the change was stored, but the device refused the organisation approval its push carried (" + p.Reason + ")"
}

// AsPushRefused returns the refused push in err.
func AsPushRefused(err error) (*PushRefusedError, bool) {
	var p *PushRefusedError
	ok := errors.As(err, &p)
	return p, ok
}

// Stored is the 2xx answer of a write that was stored although its push is
// held or was refused, or nil.
func Stored(err error) *Response {
	if h, ok := AsHeld(err); ok {
		return h.Response
	}
	if p, ok := AsPushRefused(err); ok {
		return p.Response
	}
	return nil
}

// PendingRef names one pending item of customer-held control: the API holds
// the device message under ID until the key set Control approves it.
type PendingRef struct {
	ID      string `json:"id"`
	Control string `json:"control,omitempty"`
	Class   string `json:"class,omitempty"`
}

// HeldError is a 2xx answer that says the device message the request asked
// for was not sent: the organisation's key set holds it for approval
// (customer-held control). Raw and Do return it instead of a success, so no
// caller reads a held action as done.
type HeldError struct {
	// Items are the pending items the answer names: one for a 202
	// {"pending_approval": {...}}; none for a write whose push is held
	// (X-Admrl-Push: held), which names no item.
	Items []PendingRef
	// Response is the 2xx answer itself: a document write was stored even
	// though its push is held.
	Response *Response
}

func (h *HeldError) Error() string {
	if len(h.Items) == 0 {
		return "held for organisation approval: the change was stored, its push to the device waits for an approval"
	}
	ids := make([]string, len(h.Items))
	for i, it := range h.Items {
		ids[i] = it.ID
	}
	return "held for organisation approval (pending item " + strings.Join(ids, ", ") + ")"
}

// AsHeld returns the held answer in err.
func AsHeld(err error) (*HeldError, bool) {
	var h *HeldError
	ok := errors.As(err, &h)
	return h, ok
}

// heldAnswer recognises every held shape of a 2xx answer to a request that
// acts (not GET or HEAD), or returns nil:
//   - data.pending_approval {id, control, class} (HTTP 202, every route that
//     sends one device message);
//   - the push header "held" (document writes: the document is stored), with
//     the item in the pending headers when the API names it;
//   - data.push "held" (adopt local override answers in its body).
//
// A push the device refused (header "failed" with the refused header, or
// data.push "failed" with data.push_refused) is a *PushRefusedError.
func heldAnswer(method string, status int, hdr http.Header, body []byte) error {
	if h := held(method, status, hdr, body); h != nil {
		return h
	}
	if method == http.MethodGet || method == http.MethodHead || status < 200 || status > 299 {
		return nil
	}
	resp := &Response{Status: status, Header: hdr, Body: body}
	if reason := strings.TrimSpace(hdr.Get(PushRefusedHeader)); reason != "" && strings.EqualFold(strings.TrimSpace(hdr.Get(PushHeader)), "failed") {
		return &PushRefusedError{Reason: reason, Response: resp}
	}
	var d struct {
		Push    any    `json:"push"`
		Refused string `json:"push_refused"`
	}
	if json.Unmarshal(Unwrap(body), &d) == nil && d.Push == "failed" && strings.TrimSpace(d.Refused) != "" {
		return &PushRefusedError{Reason: strings.TrimSpace(d.Refused), Response: resp}
	}
	return nil
}

func held(method string, status int, hdr http.Header, body []byte) *HeldError {
	if method == http.MethodGet || method == http.MethodHead || status < 200 || status > 299 {
		return nil
	}
	resp := &Response{Status: status, Header: hdr, Body: body}
	var d struct {
		Pending *PendingRef  `json:"pending_approval"`
		All     []PendingRef `json:"pending_approvals"`
		Push    any          `json:"push"`
	}
	if json.Unmarshal(Unwrap(body), &d) == nil {
		if d.Pending != nil && d.Pending.ID != "" {
			items := []PendingRef{*d.Pending}
			if len(d.All) > 1 { // a message with several held parts lists them all
				items = d.All
			}
			return &HeldError{Items: items, Response: resp}
		}
		if d.Push == "held" {
			return &HeldError{Response: resp}
		}
	}
	if strings.EqualFold(strings.TrimSpace(hdr.Get(PushHeader)), "held") {
		h := &HeldError{Response: resp}
		// A held device write names its item (absent from an older API, and
		// when the push was held without one).
		if id := strings.TrimSpace(hdr.Get(PendingHeader)); id != "" {
			h.Items = []PendingRef{{ID: id, Control: strings.TrimSpace(hdr.Get(PendingControlHeader)), Class: "config"}}
		}
		return h
	}
	return nil
}
