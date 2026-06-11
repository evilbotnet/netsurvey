package unifi

import (
	"context"
	"fmt"
)

// --- Integration API (official) ---

type integrationClient struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	MacAddress  string `json:"macAddress"`
	IPAddress   string `json:"ipAddress"`
	Type        string `json:"type"` // WIRED|WIRELESS|VPN
	ConnectedAt string `json:"connectedAt"`
}

type integrationPage struct {
	Offset     int                 `json:"offset"`
	Limit      int                 `json:"limit"`
	Count      int                 `json:"count"`
	TotalCount int                 `json:"totalCount"`
	Data       []integrationClient `json:"data"`
}

// integrationClients pages through the currently-connected client list.
func (c *Client) integrationClients(ctx context.Context, siteID string) ([]integrationClient, error) {
	var all []integrationClient
	offset, limit := 0, 200
	for {
		var page integrationPage
		path := fmt.Sprintf("/proxy/network/integration/v1/sites/%s/clients?offset=%d&limit=%d", siteID, offset, limit)
		if err := c.get(ctx, path, &page); err != nil {
			return all, err
		}
		all = append(all, page.Data...)
		offset += limit
		if page.Count < limit || len(page.Data) == 0 || offset >= page.TotalCount {
			break
		}
		if len(all) > 5000 { // safety bound
			break
		}
	}
	return all, nil
}

// --- Legacy API (private) — same API key works on current firmware ---

type legacyUser struct {
	MAC       string `json:"mac"`
	Hostname  string `json:"hostname"`
	Name      string `json:"name"`
	OUI       string `json:"oui"`
	IP        string `json:"ip"`
	LastIP    string `json:"last_ip"`
	FixedIP   string `json:"fixed_ip"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	// Fingerprinting fields vary across firmware; capture the common ones.
	OSName    string `json:"os_name"`
	DevIDOverride int `json:"dev_id_override"`
	Fingerprint struct {
		OSName    string `json:"os_name"`
		DevFamily string `json:"dev_family"`
	} `json:"fingerprint"`
}

type legacyResp struct {
	Data []legacyUser `json:"data"`
}

// legacyUsers fetches all clients ever seen, including offline ones.
func (c *Client) legacyUsers(ctx context.Context) ([]legacyUser, error) {
	var r legacyResp
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/user", c.Site)
	if err := c.get(ctx, path, &r); err != nil {
		return nil, err
	}
	return r.Data, nil
}

// fingerprintOS extracts a human OS string from UniFi's device fingerprint.
func fingerprintOS(u legacyUser) string {
	if u.OSName != "" {
		return u.OSName
	}
	if u.Fingerprint.OSName != "" {
		return u.Fingerprint.OSName
	}
	return u.Fingerprint.DevFamily
}
