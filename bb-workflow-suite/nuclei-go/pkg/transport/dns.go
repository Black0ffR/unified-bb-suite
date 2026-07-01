package transport

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSResponse captures DNS query results for matcher evaluation.
type DNSResponse struct {
	Name   string
	Type   string
	Values []string // formatted answer records
	Raw    string   // full formatted message
	TTL    uint32
}

// GetPart returns the string content for matcher part selection.
func (r *DNSResponse) GetPart(part string) string {
	switch strings.ToLower(part) {
	case "all", "raw", "":
		return r.Raw
	case "answer":
		return strings.Join(r.Values, "\n")
	}
	return r.Raw
}

// DNSClient wraps miekg/dns for Termux-compatible DNS querying.
// Uses the system resolver to honour Android VPN and custom DNS settings.
type DNSClient struct {
	client  *dns.Client
	servers []string
}

// NewDNSClient creates a DNSClient that reads resolvers from the system.
func NewDNSClient() *DNSClient {
	servers, _ := getSystemDNSServers()
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return &DNSClient{
		client: &dns.Client{
			Net:     "udp",
			Timeout: 5 * time.Second,
		},
		servers: servers,
	}
}

// Query sends a DNS query for the given FQDN and record type.
func (c *DNSClient) Query(fqdn, qtype string) (*DNSResponse, error) {
	qt, ok := dns.StringToType[strings.ToUpper(qtype)]
	if !ok {
		return nil, fmt.Errorf("unknown DNS type %q", qtype)
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), qt)
	m.RecursionDesired = true

	var lastErr error
	for _, server := range c.servers {
		r, _, err := c.client.Exchange(m, server)
		if err != nil {
			lastErr = err
			continue
		}

		var values []string
		var ttl uint32
		for _, ans := range r.Answer {
			values = append(values, ans.String())
			if hdr := ans.Header(); hdr != nil {
				ttl = hdr.Ttl
			}
		}

		return &DNSResponse{
			Name:   fqdn,
			Type:   qtype,
			Values: values,
			Raw:    r.String(),
			TTL:    ttl,
		}, nil
	}
	return nil, fmt.Errorf("dns query %s %s: %w", qtype, fqdn, lastErr)
}

// getSystemDNSServers reads nameserver entries from the system resolv.conf.
// On Termux, the file lives under $PREFIX/etc/resolv.conf.
// Respecting system DNS is critical for VPN and split-tunnel compatibility.
func getSystemDNSServers() ([]string, error) {
	prefix := os.Getenv("PREFIX")
	paths := []string{
		prefix + "/etc/resolv.conf",
		"/etc/resolv.conf",
		"/data/data/com.termux/files/usr/etc/resolv.conf",
	}

	for _, path := range paths {
		servers, err := parseResolvConf(path)
		if err == nil && len(servers) > 0 {
			return servers, nil
		}
	}
	return nil, fmt.Errorf("no resolv.conf found")
}

func parseResolvConf(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var servers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "nameserver") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				host := fields[1]
				if !strings.Contains(host, ":") {
					host = host + ":53"
				}
				servers = append(servers, host)
			}
		}
	}
	return servers, scanner.Err()
}
