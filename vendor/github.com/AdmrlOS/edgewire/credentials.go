package edgewire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Credential resolution (spec/client-api.md section 2.1). Sources are tried in a
// fixed order; service accounts come before the CLI login so a machine holding
// both never silently acts as the human.

// mountedCredentialsFile is the conventional path of a workload's
// service-account key on an Admiral device: a secret file delivered under
// /admrl/secrets, which the agent bind-mounts read-only into every workload.
// A variable so tests can redirect it.
var mountedCredentialsFile = "/admrl/secrets/edgewire/credentials.json"

const (
	defaultAPI   = "https://api.admrl.co"
	saKeyType    = "admrl_service_account_key"
	maxCredBytes = 64 << 10
)

// saKey is the service-account key file format. Unknown fields are ignored.
type saKey struct {
	Type     string `json:"type"`
	API      string `json:"api"`
	Org      string `json:"organisation_id"`
	SAID     string `json:"service_account_id"`
	KeyID    string `json:"key_id"`
	ClientID string `json:"client_id"`
	Secret   string `json:"client_secret"`
}

// credential is a resolved parent credential: a bearer string or a service-account key.
// A CLI-cached EdgeWire token keeps the CLI login token as cli and its expiry as
// until, so the SDK exchanges the login token once the cached token runs short.
type credential struct {
	bearer string
	sa     *saKey
	cli    string
	until  time.Time
}

// passthrough reports an already-exchanged EdgeWire token, used as is and never revoked.
func (c *credential) passthrough() bool {
	return c.sa == nil && strings.HasPrefix(c.bearer, "admrl_ew_") && (c.cli == "" || time.Until(c.until) >= 5*time.Minute)
}

func (c *credential) id() string {
	s := "bearer\x00" + c.bearer
	if c.sa != nil {
		s = "sa\x00" + c.sa.ClientID + "\x00" + c.sa.Secret
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func credError(kind, reason string) error {
	return &Error{Kind: kind, Op: "credentials", Reason: reason}
}

func parseKey(raw []byte, source string) (*saKey, error) {
	var k saKey
	if json.Unmarshal(raw, &k) != nil {
		return nil, credError("invalid_argument", "service account key from "+source+" is not a valid JSON object")
	}
	if k.Type != saKeyType {
		return nil, credError("invalid_argument", "service account key from "+source+" must have type "+saKeyType)
	}
	if k.ClientID == "" || k.Secret == "" {
		return nil, credError("invalid_argument", "service account key from "+source+" requires client_id and client_secret")
	}
	return &k, nil
}

// parseCredential accepts a bearer string or an inline service-account key document.
func parseCredential(v, source string) (*credential, error) {
	if strings.HasPrefix(strings.TrimSpace(v), "{") {
		k, err := parseKey([]byte(v), source)
		if err != nil {
			return nil, err
		}
		return &credential{sa: k}, nil
	}
	return &credential{bearer: v}, nil
}

func readKeyFile(path, source string) (*credential, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, credError("invalid_argument", "cannot read service account key "+path+" ("+source+")")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCredBytes+1))
	if err != nil || len(raw) > maxCredBytes {
		return nil, credError("invalid_argument", "cannot read service account key "+path+" ("+source+")")
	}
	k, err := parseKey(raw, path)
	if err != nil {
		return nil, err
	}
	return &credential{sa: k}, nil
}

// explicitCredential walks sources a-d; nil, nil means none was configured.
func explicitCredential(tried *[]string) (*credential, error) {
	if v := os.Getenv("ADMRL_TOKEN"); v != "" {
		return parseCredential(v, "ADMRL_TOKEN")
	}
	*tried = append(*tried, "ADMRL_TOKEN not set")
	inline, file := os.Getenv("ADMRL_SERVICE_ACCOUNT_KEY"), os.Getenv("ADMRL_SERVICE_ACCOUNT_KEY_FILE")
	switch {
	case inline != "" && file != "":
		return nil, credError("invalid_argument", "set only one of ADMRL_SERVICE_ACCOUNT_KEY and ADMRL_SERVICE_ACCOUNT_KEY_FILE")
	case inline != "":
		k, err := parseKey([]byte(inline), "ADMRL_SERVICE_ACCOUNT_KEY")
		if err != nil {
			return nil, err
		}
		return &credential{sa: k}, nil
	case file != "":
		return readKeyFile(file, "ADMRL_SERVICE_ACCOUNT_KEY_FILE")
	}
	*tried = append(*tried, "ADMRL_SERVICE_ACCOUNT_KEY(_FILE) not set")
	if p := os.Getenv("ADMRL_CREDENTIALS_FILE"); p != "" {
		return readKeyFile(p, "ADMRL_CREDENTIALS_FILE")
	}
	if _, err := os.Stat(mountedCredentialsFile); err == nil {
		return readKeyFile(mountedCredentialsFile, "mounted workload credential")
	}
	*tried = append(*tried, "no workload credential at "+mountedCredentialsFile)
	return nil, nil
}

// cliStore is the admrl CLI login file, read-only to the SDK.
type cliStore struct {
	API       string    `json:"api"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	Org       string    `json:"org"`
	EdgeWire  []struct {
		API       string    `json:"api"`
		Org       string    `json:"org"`
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"edgewire"`
}

func cliStorePath() (string, error) {
	if d := os.Getenv("ADMRL_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "credentials.json"), nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "admrl", "credentials.json"), nil
}

// displayAPI names an API for error text without userinfo, query or fragment.
func displayAPI(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "another API"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// cliLogin is source e. It never writes, locks or starts an interactive login.
func cliLogin(api, org string, tried *[]string) (*credential, string, string) {
	path, err := cliStorePath()
	if err != nil {
		*tried = append(*tried, "no CLI login (no config directory)")
		return nil, "", ""
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		*tried = append(*tried, "no CLI login at "+path)
		return nil, "", ""
	}
	var s cliStore
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &s) != nil || s.Token == "" || s.API == "" {
		*tried = append(*tried, "CLI login at "+path+" is unreadable")
		return nil, "", ""
	}
	login := strings.TrimRight(s.API, "/")
	if api != "" && api != login {
		*tried = append(*tried, "CLI login is for "+displayAPI(login))
		return nil, "", ""
	}
	if !time.Now().Add(time.Minute).Before(s.ExpiresAt) {
		*tried = append(*tried, "CLI login expired: run admrl login")
		return nil, "", ""
	}
	if org == "" {
		org = s.Org
	}
	for _, e := range s.EdgeWire {
		if strings.TrimRight(e.API, "/") == login && e.Org == org && strings.HasPrefix(e.Token, "admrl_ew_") && time.Until(e.ExpiresAt) >= 5*time.Minute {
			return &credential{bearer: e.Token, cli: s.Token, until: e.ExpiresAt}, login, org
		}
	}
	return &credential{bearer: s.Token}, login, org
}

func checkAPI(s string) (string, bool) {
	s = strings.TrimRight(s, "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname()))) {
		return "", false
	}
	return s, true
}

// resolveLANScope resolves the API and organisation of a LANOnly Open. A
// cloud credential is used if one resolves but is not required: LANOnly
// makes no control-plane call, and an offline CLI login may have expired.
func resolveLANScope(o Options) (Options, error) {
	r, err := resolveAuth(o)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, ErrNotAuthenticated) {
		return o, err
	}
	api, org := o.APIURL, o.OrgID
	if api == "" {
		api = os.Getenv("ADMRL_API")
	}
	if api == "" {
		api = defaultAPI
	}
	if org == "" {
		org = os.Getenv("ADMRL_ORG")
	}
	var ok bool
	if o.APIURL, ok = checkAPI(api); !ok || !uuidRE.MatchString(org) {
		return o, credError("invalid_argument", "LAN only: set Options.OrgID or ADMRL_ORG and the API of the stored credential")
	}
	o.OrgID = org
	return o, nil
}

// resolveAuth fills o.cred, o.APIURL and o.OrgID. It performs no network I/O.
func resolveAuth(o Options) (Options, error) {
	if o.cred != nil {
		return o, nil // already resolved (Forward, session recovery)
	}
	api := o.APIURL
	if api == "" {
		api = os.Getenv("ADMRL_API")
	}
	if api != "" {
		var ok bool
		if api, ok = checkAPI(api); !ok {
			return o, ErrInvalidArgument
		}
	}
	org := o.OrgID
	if org == "" {
		org = os.Getenv("ADMRL_ORG")
	}
	if org != "" && !uuidRE.MatchString(org) {
		return o, ErrInvalidArgument
	}
	var tried []string
	var cred *credential
	var err error
	if o.Credential != "" {
		cred, err = parseCredential(o.Credential, "Options.Credential")
	} else {
		tried = append(tried, "Options.Credential not set")
		cred, err = explicitCredential(&tried)
	}
	if err != nil {
		return o, err
	}
	switch {
	case cred == nil:
		if cred, api, org = cliLogin(api, org, &tried); cred == nil {
			return o, credError("not_authenticated", "no credential found: "+strings.Join(tried, "; "))
		}
	case cred.sa != nil:
		if api == "" {
			api = cred.sa.API
		}
		if org == "" {
			org = cred.sa.Org
		}
	}
	if api == "" {
		api = defaultAPI
	}
	var ok bool
	if o.APIURL, ok = checkAPI(api); !ok {
		return o, ErrInvalidArgument
	}
	if !uuidRE.MatchString(org) {
		return o, credError("invalid_argument", "organisation ID required: set Options.OrgID or ADMRL_ORG")
	}
	o.OrgID, o.cred = org, cred
	return o, nil
}

type jwtInfo struct {
	token   string
	expires time.Time
}

// parent returns the bearer for token exchange and revocation; for a service
// account it mints or refreshes the OAuth JWT. Callers hold c.mu.
func (c *Client) parent(ctx context.Context, api string, cred *credential, force bool) (string, bool, error) {
	if cred.sa == nil {
		if cred.cli != "" {
			return cred.cli, false, nil
		}
		return cred.bearer, false, nil
	}
	key := api + "|" + cred.id() // keyed by the secret too: a rotated secret never reuses a JWT
	if j, ok := c.jwts[key]; !force && ok && time.Until(j.expires) >= 5*time.Minute {
		return j.token, false, nil
	}
	j, err := c.oauth(ctx, api, cred.sa)
	if err != nil {
		return "", false, err
	}
	c.jwts[key] = j
	return j.token, true, nil
}

// oauth runs the client-credentials grant. Its response is plain OAuth JSON, not the API envelope.
func (c *Client) oauth(ctx context.Context, api string, k *saKey) (jwtInfo, error) {
	const op = "service-account token"
	raw, _ := json.Marshal(map[string]string{"grant_type": "client_credentials", "client_id": k.ClientID, "client_secret": k.Secret})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/v1/oauth/token", bytes.NewReader(raw))
	if err != nil {
		return jwtInfo{}, ErrInvalidArgument
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	rctx, got, cancel := budgeted(ctx)
	defer cancel()
	res, err := c.api.http.Do(req.WithContext(rctx))
	got()
	if err != nil {
		return jwtInfo{}, &Error{Kind: "unavailable", Op: op, unreach: cloudUnreachable}
	}
	defer res.Body.Close()
	var r struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		ExpiresAt   int64  `json:"expires_at"`
		Error       string `json:"error"`
	}
	derr := json.NewDecoder(io.LimitReader(res.Body, maxCredBytes)).Decode(&r)
	if r.Error == "invalid_client" || res.StatusCode == 401 {
		return jwtInfo{}, &Error{Kind: "not_authenticated", Code: res.StatusCode, Op: op, Reason: "service account key was rejected"}
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		kind := "internal"
		switch res.StatusCode {
		case 400:
			kind = "invalid_argument"
		case 429:
			kind = "limit_exceeded"
		case 503:
			kind = "unavailable"
		}
		e := &Error{Kind: kind, Code: res.StatusCode, Op: op}
		if derr != nil && res.StatusCode >= 502 && res.StatusCode <= 504 {
			e.unreach = cloudUnreachable // an edge or proxy page, not the OAuth server
		}
		return jwtInfo{}, e
	}
	exp := time.Unix(r.ExpiresAt, 0)
	if r.ExpiresAt == 0 {
		exp = time.Now().Add(time.Duration(r.ExpiresIn) * time.Second)
	}
	if derr != nil || r.AccessToken == "" || !exp.After(time.Now()) {
		return jwtInfo{}, &Error{Kind: "internal", Op: op}
	}
	return jwtInfo{token: r.AccessToken, expires: exp}, nil
}

// revokeMinted best-effort revokes live tokens this Client exchanged, within 2 s.
func (c *Client) revokeMinted() {
	c.mu.Lock()
	live := map[string]minted{}
	for id, m := range c.minted {
		if m.expires.After(time.Now()) {
			live[id] = m
		}
	}
	c.minted = map[string]minted{}
	c.revoking = true
	c.mu.Unlock()
	if len(live) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{}, len(live))
	for id, m := range live {
		go func() {
			defer func() { done <- struct{}{} }()
			c.mu.Lock()
			bearer, _, err := c.parent(ctx, m.api, m.cred, false)
			c.mu.Unlock()
			if err == nil {
				_ = c.api.call(ctx, http.MethodDelete, m.api+"/v1/edgewire/token/"+url.PathEscape(id), bearer, m.org, nil, nil)
			}
		}()
	}
	// Bound the wait too: a goroutine may queue behind an in-flight exchange on c.mu.
	for range live {
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}
