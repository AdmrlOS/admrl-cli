package cli

// admrl registry: sealed registry credentials (specs/customer-held-control.md
// C-D30). A registry credential is a sealed secret file at
// /admrl/registry/<host> (mode 0600, owner 0:0) holding the JSON of one
// admrl-core container.AuthConfig; the device's agent pulls that host's
// images with it. 'registry login' builds the JSON and runs the sealed put
// of 'secret put'; the credential is read from stdin or a no-echo prompt,
// never from a flag or the environment, and is never printed.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// The literals of C-D30 item 1, as the backend and the agent have them.
const (
	registryPrefix   = "/admrl/registry/"
	maxRegistryBytes = 16384
)

var registryHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

func validRegistryHost(h string) bool { return len(h) <= 255 && registryHostRe.MatchString(h) }

// isRegistryPath: p is in the reserved directory (valid or not).
func isRegistryPath(p string) bool {
	return p == strings.TrimSuffix(registryPrefix, "/") || strings.HasPrefix(p, registryPrefix)
}

// registryPathHost is the host of a valid registry credential path.
func registryPathHost(p string) (string, bool) {
	if h, ok := strings.CutPrefix(p, registryPrefix); ok && validRegistryHost(h) {
		return h, true
	}
	return "", false
}

// dockerHubAlias: Docker Hub's other names; the device reads docker.io for
// all three.
func dockerHubAlias(h string) bool { return h == "index.docker.io" || h == "registry-1.docker.io" }

// registryHost reads a HOST argument: lower-cased, Docker Hub's other names
// as docker.io (note says so). A pasted URL is refused, not guessed at, and
// the argument is never echoed (it may carry user:password@).
func registryHost(arg string) (host, note string, err error) {
	h := strings.ToLower(arg)
	if strings.Contains(h, "/") {
		guess := h
		if _, after, ok := strings.Cut(guess, "://"); ok {
			guess = after
		}
		guess, _, _ = strings.Cut(guess, "/")
		if i := strings.LastIndexByte(guess, '@'); i >= 0 {
			guess = guess[i+1:]
		}
		hint := ""
		if validRegistryHost(guess) {
			hint = ": " + guess
		}
		return "", "", usageErr("HOST: give the registry host only, without a scheme or path%s", hint)
	}
	if !validRegistryHost(h) {
		return "", "", usageErr("HOST: a registry host name with an optional :port, such as ghcr.io or registry.example.com:5000 (at most 255 bytes)")
	}
	if dockerHubAlias(h) {
		return "docker.io", "Docker Hub: stored as docker.io, which the device also uses for index.docker.io and registry-1.docker.io.", nil
	}
	return h, "", nil
}

// registryPathRules are the reserved path's rules for 'secret put'.
func (e *Env) registryPathRules(path string, mode uint32, uid, gid int) error {
	host, ok := registryPathHost(path)
	switch {
	case !ok:
		return usageErr("--path %s: a registry credential is at %sHOST, one lowercase registry host with an optional :port ('%s registry login HOST' writes it)", path, registryPrefix, e.name())
	case dockerHubAlias(host):
		return usageErr("--path %s: Docker Hub's credential is at %sdocker.io", path, registryPrefix)
	case mode != 0o600 || uid != 0 || gid != 0:
		return usageErr("--path %s: a registry credential is mode 0600, owner 0:0: leave out --mode, --uid and --gid", path)
	}
	return nil
}

type registryFlags struct {
	sf                                        secretFlags
	username, awsRegion, awsKeyID             string
	passwordStdin, tokenStdin, awsSecretStdin bool
}

func (e *Env) registryGroup() *cobra.Command {
	var keys string

	var lf registryFlags
	login := &cobra.Command{
		Use:   "login HOST (--configuration C | --device D) [--name NAME] (--username U [--password-stdin] | --token-stdin | --aws-region R --aws-key-id K [--aws-secret-stdin]) [--json]",
		Short: "seal a registry credential on this machine for your devices",
		Long: lines("Seals the credential for the registry HOST on this machine, as 'secret put' does, at",
			"/admrl/registry/HOST (mode 0600, owner 0:0): the devices in scope pull that host's images with it,",
			"and Admiral cannot read it. One credential form:",
			"  --username U        with the password piped on stdin (--password-stdin) or typed at a prompt",
			"  --token-stdin       an identity token piped on stdin",
			"  --aws-region R --aws-key-id K",
			"                      Amazon ECR (HOST ends in .amazonaws.com or .amazonaws.com.cn): the secret",
			"                      access key piped on stdin (--aws-secret-stdin; an optional second line is",
			"                      the session token) or typed at prompts",
			"Credentials are never taken from a flag value or the environment, and never printed. HOST is",
			"lower-cased; index.docker.io and registry-1.docker.io are stored as docker.io. Only devices whose",
			"agent takes sealed registry credentials are wrapped for; the others are named. While a device holds",
			"any sealed registry credential it pulls directly, never through the registry proxy."),
		Example: lines("  admrl registry login ghcr.io --username ci-bot --password-stdin --configuration web < token.txt",
			"  admrl registry login registry.example.com:5000 --username me --device edge-1",
			"  admrl registry login 123456789012.dkr.ecr.eu-west-1.amazonaws.com --aws-region eu-west-1 --aws-key-id AKIAEXAMPLE --configuration web"),
		Args: posArgs(1, 1, "host"),
		RunE: func(cmd *cobra.Command, a []string) error { return e.registryLogin(cmd.Context(), keys, &lf, a[0]) },
	}
	lf.sf.bindScope(login)
	nameFlag(login, &lf.sf.name)
	login.Flags().StringVar(&lf.username, "username", "", "registry user `NAME` (the password from --password-stdin or a prompt)")
	login.Flags().BoolVar(&lf.passwordStdin, "password-stdin", false, "read the password from stdin")
	login.Flags().BoolVar(&lf.tokenStdin, "token-stdin", false, "read an identity token from stdin")
	login.Flags().StringVar(&lf.awsRegion, "aws-region", "", "Amazon ECR `REGION`")
	login.Flags().StringVar(&lf.awsKeyID, "aws-key-id", "", "AWS access key `ID`")
	login.Flags().BoolVar(&lf.awsSecretStdin, "aws-secret-stdin", false, "read the AWS secret access key from stdin (a second line: the session token)")
	login.Flags().BoolVar(&lf.sf.json, "json", false, "print JSON")

	var of secretFlags
	logout := &cobra.Command{
		Use:   "logout HOST (--configuration C | --device D) [--name NAME]",
		Short: "remove a registry credential",
		Long: lines("Removes the sealed credential for the registry HOST from the configuration or device, and the",
			"content key this machine kept for it. Devices remove it with their next configuration push."),
		Example: lines("  admrl registry logout ghcr.io --configuration web"),
		Args:    posArgs(1, 1, "host"),
		RunE: func(cmd *cobra.Command, a []string) error {
			host, note, err := registryHost(a[0])
			if err != nil {
				return err
			}
			if note != "" {
				fmt.Fprintln(e.stderr, note)
			}
			return e.secretRemove(cmd.Context(), keys, &of, registryPrefix+host)
		},
	}
	of.bindScope(logout)
	nameFlag(logout, &of.name)

	rf := secretFlags{registryOnly: true}
	ls := &cobra.Command{
		Use:   "ls (--configuration C | --device D) [--json]",
		Short: "list sealed registry credentials and their state",
		Long: lines("Lists the registry credentials of a configuration or a device (with those it inherits from its",
			"configuration): the registry host, the start of the sealed hash and, for a device, the state there."),
		Example: lines("  admrl registry ls --configuration web", "  admrl registry ls --device edge-1 --json"),
		Args:    posArgs(0, 0),
		RunE:    func(cmd *cobra.Command, _ []string) error { return e.secretList(cmd.Context(), &rf) },
	}
	rf.bindScope(ls)
	ls.Flags().BoolVar(&rf.json, "json", false, "print JSON")

	g := group("registry", "seal container registry credentials on this machine for your devices", lines(
		"Registry credentials sealed on this machine: sealed secret files at /admrl/registry/HOST that the",
		"devices' agents pull with. Admiral stores and delivers them but cannot read them. Keys, recipients",
		"and 'secret sync' work as for 'admrl secret'."),
		lines("  admrl registry login ghcr.io --username ci-bot --password-stdin --configuration web < token.txt",
			"  admrl registry ls --configuration web",
			"  admrl registry logout ghcr.io --configuration web"), login, logout, ls)
	g.PersistentFlags().StringVar(&keys, "keys", "", "keys `DIR` (default $ADMRL_CONTROL_KEYS, then ~/.admrl-control)")
	return g
}

func (e *Env) registryLogin(ctx context.Context, keys string, f *registryFlags, arg string) error {
	host, note, err := registryHost(arg)
	if err != nil {
		return err
	}
	pw := f.username != "" || f.passwordStdin
	aws := f.awsRegion != "" || f.awsKeyID != "" || f.awsSecretStdin
	forms := 0
	for _, on := range []bool{pw, f.tokenStdin, aws} {
		if on {
			forms++
		}
	}
	prompt := (pw && !f.passwordStdin) || (aws && !f.awsSecretStdin)
	switch {
	case forms != 1:
		return usageErr("give one credential form: --username U [--password-stdin], --token-stdin, or --aws-region R --aws-key-id K [--aws-secret-stdin]")
	case pw && f.username == "":
		return usageErr("--password-stdin needs --username")
	case aws && (f.awsRegion == "" || f.awsKeyID == ""):
		return usageErr("the AWS form needs --aws-region and --aws-key-id")
	case aws && !strings.HasSuffix(host, ".amazonaws.com") && !strings.HasSuffix(host, ".amazonaws.com.cn"):
		return usageErr("the AWS form is for Amazon ECR hosts (ending in .amazonaws.com or .amazonaws.com.cn); %s is not one", host)
	case prompt && !isTerminal(e.stdin):
		return usageErr("stdin is not a terminal, so nothing can be typed: pipe the secret with --password-stdin or --aws-secret-stdin")
	}
	s, err := secretScopeOf(&f.sf)
	if err != nil {
		return err
	}
	if note != "" {
		fmt.Fprintln(e.stderr, note)
	}
	f.sf.path = registryPrefix + host
	return e.sealPut(ctx, keys, &f.sf, s, 0o600, "the credential", func() ([]byte, error) { return e.registryCredential(f) })
}

// regCred holds the parts of one credential; every secret part is a slice
// of a buffer registryCredential clears.
type regCred struct{ username, password, token, region, keyID, secret, session []byte }

// registryCredential reads the secret parts and returns the AuthConfig
// JSON (the caller clears it); every buffer read is cleared here.
func (e *Env) registryCredential(f *registryFlags) ([]byte, error) {
	var bufs [][]byte
	defer func() {
		for _, b := range bufs {
			clear(b)
		}
	}()
	stdin := func(max int) ([][]byte, error) {
		buf, ls, err := readStdinLines(e.stdin, max)
		bufs = append(bufs, buf)
		return ls, err
	}
	ask := func(p string) ([]byte, error) {
		fmt.Fprint(e.stderr, p)
		b, err := readNoEcho(e.stdin)
		fmt.Fprintln(e.stderr)
		bufs = append(bufs, b)
		return b, err
	}
	var c regCred
	var err error
	var ls [][]byte
	switch {
	case f.tokenStdin:
		if ls, err = stdin(1); err == nil {
			c.token = ls[0]
		}
	case f.awsKeyID != "":
		c.region, c.keyID = []byte(f.awsRegion), []byte(f.awsKeyID)
		if f.awsSecretStdin {
			if ls, err = stdin(2); err == nil {
				c.secret = ls[0]
				if len(ls) == 2 {
					c.session = ls[1]
				}
			}
		} else if c.secret, err = ask("AWS secret access key: "); err == nil {
			c.session, err = ask("AWS session token (Enter for none): ")
		}
	default:
		c.username = []byte(f.username)
		if f.passwordStdin {
			if ls, err = stdin(1); err == nil {
				c.password = ls[0]
			}
		} else {
			c.password, err = ask("Password for " + f.username + ": ")
		}
	}
	switch {
	case err != nil:
		return nil, err
	case len(c.password)+len(c.token)+len(c.secret) == 0:
		return nil, errors.New("the secret is empty")
	}
	for _, b := range [][]byte{c.username, c.password, c.token, c.region, c.keyID, c.secret, c.session} {
		if !utf8.Valid(b) {
			return nil, errors.New("the credential is not valid UTF-8 text")
		}
	}
	return c.json(), nil
}

// readNoEcho reads a line from the terminal f without echo; tests replace it.
var readNoEcho = func(f any) ([]byte, error) {
	fd, ok := fdOf(f)
	if !ok {
		return nil, errors.New("stdin is not a terminal")
	}
	return term.ReadPassword(fd)
}

// readStdinLines reads at most maxRegistryBytes from r into one buffer
// (returned for the caller to clear, also on error) and splits it into at
// most max lines: one trailing newline and each line's CR are dropped.
func readStdinLines(r io.Reader, max int) ([]byte, [][]byte, error) {
	buf := make([]byte, maxRegistryBytes+1)
	n, err := io.ReadFull(r, buf)
	switch {
	case err == nil:
		return buf, nil, fmt.Errorf("stdin holds more than %d bytes", maxRegistryBytes)
	case !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF):
		return buf, nil, fmt.Errorf("read stdin: %w", err)
	}
	ls := bytes.Split(bytes.TrimSuffix(buf[:n], []byte("\n")), []byte("\n"))
	if len(ls) > max {
		return buf, nil, fmt.Errorf("stdin holds %d lines; give at most %d", len(ls), max)
	}
	for i := range ls {
		ls[i] = bytes.TrimSuffix(ls[i], []byte("\r"))
	}
	return buf, ls, nil
}

// json is the container.AuthConfig JSON, member names as the agent takes
// them, empty members left out. It is built in one buffer sized up front
// (no copy left behind by growing), without a Go string of any secret.
func (c *regCred) json() []byte {
	n := 32
	for _, v := range [][]byte{c.username, c.password, c.token, c.region, c.keyID, c.secret, c.session} {
		n += 24 + 6*len(v)
	}
	b := make([]byte, 1, n)
	b[0] = '{'
	comma := func() {
		if b[len(b)-1] != '{' {
			b = append(b, ',')
		}
	}
	member := func(k string, v []byte) {
		if len(v) == 0 {
			return
		}
		comma()
		b = append(append(append(b, '"'), k...), '"', ':')
		b = appendJSONString(b, v)
	}
	member("username", c.username)
	member("password", c.password)
	member("identitytoken", c.token)
	if len(c.keyID) > 0 {
		comma()
		b = append(b, `"aws":{`...)
		member("region", c.region)
		member("accessKeyId", c.keyID)
		member("secretAccessKey", c.secret)
		member("sessionToken", c.session)
		b = append(b, '}')
	}
	return append(b, '}')
}

// appendJSONString appends s (valid UTF-8) as a JSON string.
func appendJSONString(dst, s []byte) []byte {
	const hexDigits = "0123456789abcdef"
	dst = append(dst, '"')
	for _, ch := range s {
		switch {
		case ch == '"' || ch == '\\':
			dst = append(dst, '\\', ch)
		case ch < 0x20:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[ch>>4], hexDigits[ch&0xf])
		default:
			dst = append(dst, ch)
		}
	}
	return append(dst, '"')
}
