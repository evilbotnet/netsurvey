// Package unifi reads client and device inventory from a UniFi Dream
// Router's local API. It uses the official Integration API for the live
// client list and the legacy API for the long-memory "all known clients"
// list (which includes offline devices that are asleep during a scan).
package unifi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
)

type Client struct {
	BaseURL string // https://192.168.1.1
	APIKey  string
	Site    string // "default"
	http    *http.Client
}

// New builds a client with a TLS config that accepts the UDR's self-signed
// certificate. InsecureSkipVerify is scoped to this client only.
func New(baseURL, apiKey, site string) *Client {
	if site == "" {
		site = "default"
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Site:    site,
		http: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

func (c *Client) Name() string { return model.SourceUniFi }

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", c.APIKey)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("unifi %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Site is one UniFi site.
type Site struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type sitesResp struct {
	Data []Site `json:"data"`
}

// Sites lists configured sites (also serves as a credential test).
func (c *Client) Sites(ctx context.Context) ([]Site, error) {
	var r sitesResp
	if err := c.get(ctx, "/proxy/network/integration/v1/sites", &r); err != nil {
		return nil, err
	}
	return r.Data, nil
}

// resolveSiteID maps the configured site name to its Integration API id.
func (c *Client) resolveSiteID(ctx context.Context) (string, error) {
	sites, err := c.Sites(ctx)
	if err != nil {
		return "", err
	}
	for _, s := range sites {
		if s.Name == c.Site {
			return s.ID, nil
		}
	}
	if len(sites) > 0 {
		return sites[0].ID, nil // single-site UDRs: take the only one
	}
	return "", fmt.Errorf("no UniFi sites returned")
}

// Collect merges the live Integration client list with the legacy
// all-known-clients list. The legacy call is best-effort: if it 401s on
// older firmware, the live list still produces observations.
func (c *Client) Collect(ctx context.Context, _ discover.Target) ([]model.Observation, error) {
	siteID, err := c.resolveSiteID(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()

	byMAC := map[string]*model.Observation{}

	live, err := c.integrationClients(ctx, siteID)
	if err != nil {
		return nil, err
	}
	for _, cl := range live {
		mac := model.NormalizeMAC(cl.MacAddress)
		if mac == "" {
			continue
		}
		o := obsFor(byMAC, mac, now)
		o.IP = firstNonEmpty(cl.IPAddress, o.IP)
		o.UniFi.Alias = firstNonEmpty(cl.Name, o.UniFi.Alias)
		o.UniFi.Wired = strings.EqualFold(cl.Type, "WIRED")
		if t, err := time.Parse(time.RFC3339, cl.ConnectedAt); err == nil {
			o.UniFi.LastSeen = now
			_ = t
		}
		o.UniFi.LastSeen = now // currently connected
	}

	// Legacy all-known clients (offline included). Best-effort.
	known, legacyErr := c.legacyUsers(ctx)
	for _, u := range known {
		mac := model.NormalizeMAC(u.MAC)
		if mac == "" {
			continue
		}
		o := obsFor(byMAC, mac, now)
		o.IP = firstNonEmpty(o.IP, u.IP, u.LastIP, u.FixedIP)
		o.Hostname = firstNonEmpty(u.Hostname, o.Hostname)
		o.UniFi.Alias = firstNonEmpty(o.UniFi.Alias, u.Name)
		if u.OUI != "" && o.Vendor == "" {
			o.Vendor = u.OUI
		}
		o.OS = firstNonEmpty(o.OS, fingerprintOS(u))
		if u.FirstSeen > 0 {
			o.UniFi.FirstSeen = time.Unix(u.FirstSeen, 0)
		}
		if u.LastSeen > 0 {
			ls := time.Unix(u.LastSeen, 0)
			if ls.After(o.UniFi.LastSeen) {
				o.UniFi.LastSeen = ls
			}
		}
	}

	out := make([]model.Observation, 0, len(byMAC))
	for _, o := range byMAC {
		out = append(out, *o)
	}
	// A legacy failure is non-fatal but worth surfacing in the scan summary.
	if legacyErr != nil && len(live) == 0 {
		return out, legacyErr
	}
	return out, nil
}

func obsFor(m map[string]*model.Observation, mac string, now time.Time) *model.Observation {
	o, ok := m[mac]
	if !ok {
		o = &model.Observation{Source: model.SourceUniFi, MAC: mac, SeenAt: now, UniFi: &model.UniFiMeta{}}
		m[mac] = o
	}
	return o
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
