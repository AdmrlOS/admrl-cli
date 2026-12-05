package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// cmdError is a usage mistake tied to the command it was made on: an
// unknown subcommand, a missing argument or a bad flag. It exits 2.
type cmdError struct {
	cmd     *cobra.Command
	msg     string
	path    bool     // prefix the message with the command path ("admrl get device: ...")
	usage   bool     // also print the command's one-line usage
	suggest []string // "Did you mean" candidates
}

func (c *cmdError) Error() string { return c.msg }

func missingArg(cmd *cobra.Command, name string) error {
	return &cmdError{cmd: cmd, msg: "missing <" + name + ">", path: true, usage: true}
}

func extraArg(cmd *cobra.Command, arg string) error {
	return &cmdError{cmd: cmd, msg: fmt.Sprintf("unexpected argument %q", arg), path: true, usage: true}
}

func unknownCommand(cmd *cobra.Command, arg string) error {
	msg := fmt.Sprintf("unknown command %q", arg)
	if cmd.HasParent() {
		msg += fmt.Sprintf(" for %q", cmd.CommandPath())
	}
	return &cmdError{cmd: cmd, msg: msg, suggest: cmd.SuggestionsFor(arg)}
}

// flagError turns a pflag parse failure into a cmdError.
func flagError(cmd *cobra.Command, err error) error {
	return &cmdError{cmd: cmd, msg: err.Error()}
}

// debugOn reports ADMRL_DEBUG=1|true.
func debugOn() bool {
	d := os.Getenv("ADMRL_DEBUG")
	return d == "1" || d == "true"
}

// hintLine is the pointer to the command's own help.
func hintLine(cmd *cobra.Command) string {
	return "Run '" + cmd.CommandPath() + " --help' for usage."
}

// report prints err the way every command failure is shown and returns
// the exit code.
func (e *Env) report(cmd *cobra.Command, err error) int {
	w := e.stderr
	st := ui.For(w, e.color)
	code := exitCode(err)
	prefix := st.Red(e.name() + ":")
	if n := e.name(); n != "admrl" {
		err = renamedError{err: err, msg: rename(err.Error(), n)}
	}

	var ce *cmdError
	if errors.As(err, &ce) {
		if ce.path {
			prefix = st.Red(ce.cmd.CommandPath() + ":")
		}
		fmt.Fprintln(w, prefix, ce.msg)
		if len(ce.suggest) > 0 {
			fmt.Fprintln(w, "Did you mean this? ", strings.Join(ce.suggest, ", "))
		}
		if ce.usage {
			fmt.Fprintln(w, "Usage:", ce.cmd.UseLine())
		}
		fmt.Fprintln(w, st.Dim(hintLine(ce.cmd)))
		return exitUsage
	}

	if msg, hint, ok := networkProblem(err); ok {
		fmt.Fprintln(w, prefix, msg)
		fmt.Fprintln(w, st.Dim(hint))
		if debugOn() {
			fmt.Fprintln(w, st.Dim("debug: "+err.Error()))
		}
		return code
	}

	// Messages carry server text: escape terminal controls, keep the lines.
	if msg := err.Error(); msg != "" {
		fmt.Fprintln(w, prefix, inertLines(msg))
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		if ae.Detail != "" && !strings.Contains(err.Error(), ae.Detail) {
			fmt.Fprintln(w, "  detail:", inert(ae.Detail))
		}
		for _, f := range ae.Fields {
			fmt.Fprintln(w, "  -", inert(f))
		}
	}
	r := deviceRefused(err)
	if pr, ok := api.AsPushRefused(err); ok {
		r = pr.Reason
	}
	if r != "" {
		fmt.Fprintln(w, "  the device refused the organisation approval:", refusalText(r))
	}
	if h, ok := api.AsHeld(err); ok && len(h.Items) > 0 {
		for _, it := range h.Items {
			_, name := splitControl(it.Control)
			fmt.Fprintf(w, "Approve it with: %s approve sign %s --name %s\n", e.name(), inert(it.ID), inert(name))
		}
	}
	var xe *exitErr
	if code == exitUsage && cmd != nil && errors.As(err, &xe) && !strings.Contains(err.Error(), "\n") {
		fmt.Fprintln(w, st.Dim(hintLine(cmd)))
	}
	return code
}

// renamedError is err with the program name replaced in its message; As and
// Is still see err.
type renamedError struct {
	err error
	msg string
}

func (r renamedError) Error() string { return r.msg }
func (r renamedError) Unwrap() error { return r.err }

// internalError reports a recovered panic.
func (e *Env) internalError(r any) int {
	st := ui.For(e.stderr, e.color)
	fmt.Fprintln(e.stderr, st.Red(e.name()+":"), fmt.Sprintf("internal error: %v", r))
	fmt.Fprintln(e.stderr, "This is a bug. Please report it with: admrl version")
	if debugOn() {
		e.stderr.Write(debug.Stack())
	}
	return exitError
}

const netHint = "Check your network connection, or the --api / ADMRL_API setting."

// networkProblem maps transport failures to a one-line explanation and a
// hint. ok is false for errors that are not about reaching the server.
func networkProblem(err error) (msg, hint string, ok bool) {
	var (
		ue  *url.Error
		oe  *net.OpError
		dns *net.DNSError
	)
	viaHTTP := errors.As(err, &ue)
	errors.As(err, &oe)
	errors.As(err, &dns)
	host := hostOf(ue, oe, dns)

	var (
		unknownCA x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		invalid   x509.CertificateInvalidError
		verify    *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &unknownCA), errors.As(err, &hostErr), errors.As(err, &invalid), errors.As(err, &verify):
		reason := strings.TrimPrefix(root(err).Error(), "x509: ")
		return fmt.Sprintf("cannot verify the TLS certificate of %s: %s", host, reason),
			"If a proxy or security product intercepts TLS, add its CA to the system trust store; also check the date and time.", true
	case viaHTTP && strings.Contains(ue.Error(), "proxyconnect"):
		return fmt.Sprintf("cannot reach %s: the proxy did not accept the connection", host),
			"Check your HTTP_PROXY / HTTPS_PROXY / NO_PROXY settings.", true
	case dns != nil:
		return fmt.Sprintf("cannot reach %s: name lookup failed (%s)", host, dnsReason(dns)), netHint, true
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return fmt.Sprintf("cannot reach %s: timed out", host), netHint, true
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Sprintf("cannot reach %s: connection refused", host), netHint, true
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return fmt.Sprintf("cannot reach %s: network is unreachable", host), netHint, true
	case errors.Is(err, syscall.ECONNRESET):
		return fmt.Sprintf("cannot reach %s: connection reset", host), netHint, true
	case (viaHTTP || oe != nil) && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)):
		return fmt.Sprintf("cannot reach %s: the connection closed unexpectedly", host), netHint, true
	case oe != nil && oe.Op == "dial":
		return fmt.Sprintf("cannot reach %s: %s", host, root(err)), netHint, true
	}
	return "", "", false
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func dnsReason(d *net.DNSError) string {
	if d.IsNotFound {
		return "no such host"
	}
	if d.IsTimeout {
		return "timed out"
	}
	return "temporary failure"
}

func root(err error) error {
	for {
		u := errors.Unwrap(err)
		if u == nil {
			return err
		}
		err = u
	}
}

// hostOf names the server in a network error, without a port.
func hostOf(ue *url.Error, oe *net.OpError, dns *net.DNSError) string {
	if ue != nil {
		if u, err := url.Parse(ue.URL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if dns != nil && dns.Name != "" {
		return dns.Name
	}
	if oe != nil && oe.Addr != nil {
		if h, _, err := net.SplitHostPort(oe.Addr.String()); err == nil {
			return h
		}
		return oe.Addr.String()
	}
	return "the server"
}
