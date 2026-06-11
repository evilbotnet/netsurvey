package nmapscan

import (
	"encoding/xml"
	"strings"
	"time"

	"github.com/evilbotnet/netsurvey/internal/model"
)

// Minimal nmap XML schema — only the fields the inventory uses.
type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    struct{ State string `xml:"state,attr"` } `xml:"status"`
	Addresses []struct {
		Addr     string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
		Vendor   string `xml:"vendor,attr"`
	} `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports []nmapPort `xml:"ports>port"`
	OS    []struct {
		Name string `xml:"name,attr"`
	} `xml:"os>osmatch"`
}

type nmapPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct{ State string `xml:"state,attr"` } `xml:"state"`
	Service  struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		OSType  string `xml:"ostype,attr"`
	} `xml:"service"`
}

// ParseXML converts nmap -oX output into observations.
func ParseXML(data []byte, seenAt time.Time) ([]model.Observation, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, err
	}
	var out []model.Observation
	for _, h := range run.Hosts {
		if h.Status.State != "up" {
			continue
		}
		o := model.Observation{Source: model.SourceNmap, SeenAt: seenAt}
		for _, a := range h.Addresses {
			switch a.AddrType {
			case "ipv4":
				o.IP = a.Addr
			case "mac":
				o.MAC = a.Addr
				if a.Vendor != "" {
					o.Vendor = a.Vendor
				}
			}
		}
		if len(h.Hostnames) > 0 {
			o.Hostname = h.Hostnames[0].Name
		}
		if len(h.OS) > 0 {
			o.OS = h.OS[0].Name
		}
		osVotes := map[string]int{}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			o.Ports = append(o.Ports, model.PortObs{
				Port:    p.PortID,
				Proto:   p.Protocol,
				State:   p.State.State,
				Service: p.Service.Name,
				Product: p.Service.Product,
				Version: p.Service.Version,
			})
			if t := strings.TrimSpace(p.Service.OSType); t != "" {
				osVotes[t]++
			}
		}
		// Service-banner ostype as a weak OS hint when no osmatch.
		if o.OS == "" {
			best, n := "", 0
			for t, c := range osVotes {
				if c > n {
					best, n = t, c
				}
			}
			o.OS = best
		}
		if o.IP != "" || o.MAC != "" {
			out = append(out, o)
		}
	}
	return out, nil
}
