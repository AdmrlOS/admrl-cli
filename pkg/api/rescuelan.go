package api

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
)

// RescueLANRequest is the body of POST /v1/cli/rescue/lan/credentials: a
// rescue LAN credential for holder, on devices or fleets, for apps.
type RescueLANRequest struct {
	HolderPub  identity.PublicKey `json:"-"`
	Devices    []string           `json:"devices,omitempty"`
	Fleets     []string           `json:"fleets,omitempty"`
	Apps       []string           `json:"apps"`
	Services   []string           `json:"services,omitempty"`
	TTLSeconds int                `json:"ttl_seconds,omitempty"`
}

// RescueLANScope is what a rescue LAN credential covers.
type RescueLANScope struct {
	OrganisationID string   `json:"organisation_id"`
	Devices        []string `json:"devices,omitempty"`
	Fleets         []string `json:"fleets,omitempty"`
	Apps           []string `json:"apps,omitempty"`
	Services       []string `json:"services,omitempty"`
}

// RescueLANCredential is an issued rescue LAN credential: the signed
// credential, the certificate of its signing key, the current device
// certificates of the devices in scope and the certificates of their
// signing keys.
type RescueLANCredential struct {
	ID          string               `json:"id"`
	Credential  trust.SignedObject   `json:"credential"`
	IssuerCert  *trust.SignedObject  `json:"issuer_cert,omitempty"`
	ExpiresAt   time.Time            `json:"expires_at"`
	DeviceCerts []trust.SignedObject `json:"device_certs"`
	IssuerCerts []trust.SignedObject `json:"issuer_certs"`
	Scope       RescueLANScope       `json:"scope"`
}

// RescueLANListed is one entry of GET /v1/cli/rescue/lan/credentials: the
// credential record, with its scope as top-level fields.
type RescueLANListed struct {
	ID             string     `json:"id"`
	OrganisationID string     `json:"organisation_id"`
	PrincipalID    string     `json:"principal_id,omitempty"`
	Staff          bool       `json:"staff,omitempty"`
	Devices        []string   `json:"devices,omitempty"`
	Fleets         []string   `json:"fleets,omitempty"`
	Apps           []string   `json:"apps,omitempty"`
	Services       []string   `json:"services,omitempty"`
	IssuedAt       time.Time  `json:"issued_at,omitempty"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokedBy      string     `json:"revoked_by,omitempty"`
}

// Scope is the listed credential's scope.
func (r RescueLANListed) Scope() RescueLANScope {
	return RescueLANScope{OrganisationID: r.OrganisationID, Devices: r.Devices, Fleets: r.Fleets, Apps: r.Apps, Services: r.Services}
}

const rescueLANPath = "/v1/cli/rescue/lan/credentials"

// IssueRescueLAN asks for a rescue LAN credential (CLI token only). org is
// the X-Organization-ID ("" omits it: staff admin apps on unpaired devices).
func (c *Client) IssueRescueLAN(ctx context.Context, org string, r RescueLANRequest) (*RescueLANCredential, error) {
	ed, ml := r.HolderPub.B64()
	body := struct {
		HolderPub clientPub `json:"holder_pub"`
		RescueLANRequest
	}{clientPub{ed, ml}, r}
	var out RescueLANCredential
	if err := c.doAs(ctx, c.Token, orgHeader(org), http.MethodPost, rescueLANPath, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRescueLAN lists the caller's (an org admin: the organisation's, a
// platform admin: all) unexpired rescue LAN credentials.
func (c *Client) ListRescueLAN(ctx context.Context, org string) ([]RescueLANListed, error) {
	var out []RescueLANListed
	if err := c.doAs(ctx, c.Token, orgHeader(org), http.MethodGet, rescueLANPath, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeRescueLAN revokes a rescue LAN credential (idempotent).
func (c *Client) RevokeRescueLAN(ctx context.Context, org, id string) error {
	return c.doAs(ctx, c.Token, orgHeader(org), http.MethodDelete, rescueLANPath+"/"+url.PathEscape(id), nil, nil)
}

func orgHeader(org string) map[string]string {
	if org == "" {
		return nil
	}
	return map[string]string{OrgHeader: org}
}
