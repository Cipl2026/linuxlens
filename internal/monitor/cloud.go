package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Cloud metadata services answer only on these fixed addresses, documented by
// each provider. They are never taken from configuration or user input.
const (
	linkLocalMetadata = "http://169.254.169.254"
	alibabaMetadata   = "http://100.100.100.200" // Alibaba Cloud ECS
)

type cloudProvider struct {
	ID   string
	Name string
}

var (
	providerAWS          = cloudProvider{"aws", "Amazon Web Services (EC2)"}
	providerGCP          = cloudProvider{"gcp", "Google Cloud (Compute Engine)"}
	providerAzure        = cloudProvider{"azure", "Microsoft Azure"}
	providerDigitalOcean = cloudProvider{"digitalocean", "DigitalOcean"}
	providerOracle       = cloudProvider{"oracle", "Oracle Cloud"}
	providerHetzner      = cloudProvider{"hetzner", "Hetzner Cloud"}
	providerLinode       = cloudProvider{"linode", "Akamai / Linode"}
	providerVultr        = cloudProvider{"vultr", "Vultr"}
	providerAlibaba      = cloudProvider{"alibaba", "Alibaba Cloud"}
	providerOpenStack    = cloudProvider{"openstack", "OpenStack-based cloud"}
)

// azureAssetTag is the chassis asset tag Azure sets on every VM.
const azureAssetTag = "7783-7084-3265-9085-8269-3286-77"

type dmiInfo struct {
	SysVendor, ProductName, BIOSVendor, BIOSVersion, AssetTag, BoardVendor string
}

func readDMI(root string) dmiInfo {
	d := filepath.Join(root, "sys/class/dmi/id")
	return dmiInfo{
		SysVendor: read(filepath.Join(d, "sys_vendor")), ProductName: read(filepath.Join(d, "product_name")),
		BIOSVendor: read(filepath.Join(d, "bios_vendor")), BIOSVersion: read(filepath.Join(d, "bios_version")),
		AssetTag: read(filepath.Join(d, "chassis_asset_tag")), BoardVendor: read(filepath.Join(d, "board_vendor")),
	}
}

// detectProvider identifies the cloud from local hardware (DMI) data only.
// It returns ok=false when nothing matches; it never guesses.
func detectProvider(d dmiInfo) (cloudProvider, bool) {
	all := strings.ToLower(strings.Join([]string{d.SysVendor, d.ProductName, d.BIOSVendor, d.BIOSVersion, d.BoardVendor}, "|"))
	switch {
	case strings.Contains(all, "amazon ec2") || strings.Contains(strings.ToLower(d.BIOSVersion), "amazon"):
		return providerAWS, true
	case strings.Contains(all, "google compute engine") || d.SysVendor == "Google":
		return providerGCP, true
	case d.AssetTag == azureAssetTag:
		return providerAzure, true
	case strings.Contains(all, "digitalocean"):
		return providerDigitalOcean, true
	case d.AssetTag == "OracleCloud.com":
		return providerOracle, true
	case strings.Contains(all, "hetzner"):
		return providerHetzner, true
	case strings.Contains(all, "linode") || strings.Contains(all, "akamai"):
		return providerLinode, true
	case strings.Contains(all, "vultr"):
		return providerVultr, true
	case strings.Contains(all, "alibaba cloud"):
		return providerAlibaba, true
	case strings.Contains(all, "openstack"):
		return providerOpenStack, true
	}
	return cloudProvider{}, false
}

// hypervisorName describes a non-cloud virtual machine from DMI, or "".
func hypervisorName(d dmiInfo) string {
	all := strings.ToLower(d.SysVendor + "|" + d.ProductName)
	switch {
	case strings.Contains(all, "qemu") || strings.Contains(all, "kvm"):
		return "QEMU/KVM virtual machine"
	case strings.Contains(all, "vmware"):
		return "VMware virtual machine"
	case strings.Contains(all, "virtualbox") || strings.Contains(all, "innotek"):
		return "VirtualBox virtual machine"
	case strings.Contains(all, "microsoft corporation") && strings.Contains(all, "virtual machine"):
		return "Hyper-V virtual machine"
	case strings.Contains(all, "xen"):
		return "Xen virtual machine"
	}
	return ""
}

var metadataValue = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)

// metadataClient talks to a provider's instance metadata service with short
// timeouts, no proxy and no redirects.
type metadataClient struct {
	base, alibabaBase string
	http              *http.Client
}

func newMetadataClient() *metadataClient {
	return &metadataClient{
		base: linkLocalMetadata, alibabaBase: alibabaMetadata,
		http: &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				Proxy:                 nil, // never send metadata requests through a proxy
				DialContext:           (&net.Dialer{Timeout: time.Second}).DialContext,
				ResponseHeaderTimeout: 2 * time.Second,
				MaxIdleConns:          1,
				DisableKeepAlives:     true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (m *metadataClient) do(ctx context.Context, method, path string, headers map[string]string) (string, http.Header, error) {
	return m.doAt(ctx, m.base, method, path, headers, 1024)
}

func (m *metadataClient) doAt(ctx context.Context, base, method, path string, headers map[string]string, limit int64) (string, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, base+path, nil)
	if err != nil {
		return "", nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", nil, err
	}
	if int64(len(body)) > limit {
		return "", nil, errors.New("response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return "", resp.Header, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return strings.TrimSpace(string(body)), resp.Header, nil
}

func (m *metadataClient) value(ctx context.Context, path string, headers map[string]string) (string, error) {
	return m.valueAt(ctx, m.base, path, headers)
}

func (m *metadataClient) valueAt(ctx context.Context, base, path string, headers map[string]string) (string, error) {
	v, _, err := m.doAt(ctx, base, http.MethodGet, path, headers, 1024)
	if err != nil {
		return "", err
	}
	if !metadataValue.MatchString(v) {
		return "", errors.New("unexpected response")
	}
	return v, nil
}

// region asks the provider's metadata service for region and zone.
func (m *metadataClient) region(ctx context.Context, p cloudProvider) (region, zone string, err error) {
	switch p.ID {
	case "aws": // IMDSv2: session token first
		token, _, err := m.do(ctx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
		if err != nil || token == "" {
			return "", "", fmt.Errorf("IMDSv2 token: %w", errOrEmpty(err))
		}
		h := map[string]string{"X-aws-ec2-metadata-token": token}
		region, err = m.value(ctx, "/latest/meta-data/placement/region", h)
		if err != nil {
			return "", "", err
		}
		zone, _ = m.value(ctx, "/latest/meta-data/placement/availability-zone", h)
		return region, zone, nil
	case "gcp":
		v, hdr, err := m.do(ctx, http.MethodGet, "/computeMetadata/v1/instance/zone", map[string]string{"Metadata-Flavor": "Google"})
		if err != nil {
			return "", "", err
		}
		if hdr.Get("Metadata-Flavor") != "Google" || !metadataValue.MatchString(v) {
			return "", "", errors.New("unexpected response")
		}
		zone = v[strings.LastIndex(v, "/")+1:] // projects/123/zones/us-central1-a
		if i := strings.LastIndex(zone, "-"); i > 0 {
			region = zone[:i]
		}
		return region, zone, nil
	case "azure":
		h := map[string]string{"Metadata": "true"}
		region, err = m.value(ctx, "/metadata/instance/compute/location?api-version=2021-02-01&format=text", h)
		if err != nil {
			return "", "", err
		}
		zone, _ = m.value(ctx, "/metadata/instance/compute/zone?api-version=2021-02-01&format=text", h)
		return region, zone, nil
	case "digitalocean":
		region, err = m.value(ctx, "/metadata/v1/region", nil)
		return region, "", err
	case "oracle":
		h := map[string]string{"Authorization": "Bearer Oracle"}
		if region, err = m.value(ctx, "/opc/v2/instance/canonicalRegionName", h); err != nil {
			region, err = m.value(ctx, "/opc/v2/instance/region", h)
		}
		return region, "", err
	case "hetzner":
		zone, err = m.value(ctx, "/hetzner/v1/metadata/availability-zone", nil)
		if err != nil {
			return "", "", err
		}
		region, _ = m.value(ctx, "/hetzner/v1/metadata/region", nil)
		return region, zone, nil
	case "linode": // Akamai Metadata service: token first, plain-text "key: value" lines
		token, _, err := m.do(ctx, http.MethodPut, "/v1/token", map[string]string{"Metadata-Token-Expiry-Seconds": "60"})
		if err != nil || !metadataValue.MatchString(token) {
			return "", "", fmt.Errorf("metadata token: %w", errOrEmpty(err))
		}
		body, _, err := m.doAt(ctx, m.base, http.MethodGet, "/v1/instance", map[string]string{"Metadata-Token": token, "Accept": "text/plain"}, 16<<10)
		if err != nil {
			return "", "", err
		}
		for _, line := range strings.Split(body, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "region" {
				if v = strings.TrimSpace(v); metadataValue.MatchString(v) {
					return v, "", nil
				}
			}
		}
		return "", "", errors.New("no region in instance metadata")
	case "vultr":
		region, err = m.value(ctx, "/v1/region/regioncode", nil)
		return region, "", err
	case "alibaba": // hardened mode: session token first
		token, _, err := m.doAt(ctx, m.alibabaBase, http.MethodPut, "/latest/api/token", map[string]string{"X-aliyun-ecs-metadata-token-ttl-seconds": "60"}, 1024)
		if err != nil || !metadataValue.MatchString(token) {
			return "", "", fmt.Errorf("metadata token: %w", errOrEmpty(err))
		}
		h := map[string]string{"X-aliyun-ecs-metadata-token": token}
		if region, err = m.valueAt(ctx, m.alibabaBase, "/latest/meta-data/region-id", h); err != nil {
			return "", "", err
		}
		zone, _ = m.valueAt(ctx, m.alibabaBase, "/latest/meta-data/zone-id", h)
		return region, zone, nil
	case "openstack": // OpenStack reports an availability zone only, not a region
		body, _, err := m.doAt(ctx, m.base, http.MethodGet, "/openstack/latest/meta_data.json", nil, 256<<10)
		if err != nil {
			return "", "", err
		}
		var md struct {
			AvailabilityZone string `json:"availability_zone"`
		}
		if json.Unmarshal([]byte(body), &md) != nil || !metadataValue.MatchString(md.AvailabilityZone) {
			return "", "", errors.New("unexpected response")
		}
		return "", md.AvailabilityZone, nil
	}
	return "", "", errors.New("no supported metadata service for this provider")
}

func errOrEmpty(err error) error {
	if err != nil {
		return err
	}
	return errors.New("empty token")
}

// cloudLocate is the cloud-metadata location source. It runs only when the
// hardware (DMI) identifies a supported provider, so ordinary servers never
// send a metadata request.
func cloudLocate(ctx context.Context, d dmiInfo, enabled bool, client *metadataClient) locResult {
	p, found := detectProvider(d)
	if !found {
		why := "Hardware information does not identify a supported cloud provider."
		if d == (dmiInfo{}) {
			why = "This machine exposes no hardware (DMI) information, so no cloud provider can be identified."
		} else if hv := hypervisorName(d); hv != "" {
			why = hv + "; no supported cloud provider was recognised."
		}
		return locResult{status: "not-applicable", detail: why}
	}
	if !enabled {
		return locResult{status: "disabled", detail: p.Name + " detected, but metadata lookups are off (LINUXLENS_CLOUD_METADATA=false)."}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	region, zone, err := client.region(ctx, p)
	if err != nil || (region == "" && zone == "") {
		reason := p.Name + " detected, but its metadata service did not return a region"
		if err != nil {
			reason += " (" + err.Error() + ")"
		}
		return locResult{status: "failed", detail: reason + ". Some providers disable or firewall the metadata service."}
	}
	addr := "169.254.169.254"
	if p.ID == "alibaba" {
		addr = "100.100.100.200"
	}
	loc := Location{Kind: "cloud-region", KindLabel: "Cloud region", Region: region, Zone: zone,
		Source: p.Name + " instance metadata (" + addr + ")", Detail: "Reported by the " + p.Name + " instance metadata service. A region is the provider's data-centre area, not a street address."}
	if region == "" {
		loc.KindLabel = "Cloud availability zone"
		loc.Detail = "Reported by the " + p.Name + " metadata service. OpenStack clouds name availability zones freely, so this may not describe a place."
	}
	return locResult{status: "used", loc: loc, detail: "Region " + firstNonEmpty(region, "not reported") + "."}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
