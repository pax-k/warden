package geo

import "strings"

// hostingASNs are well-known cloud and hosting networks. Traffic from them is
// usually a server, not a person: rented VPSs are where most scanning comes
// from. The list is deliberately short and conservative.
var hostingASNs = map[uint32]string{
	16509: "Amazon AWS", 14618: "Amazon AWS", 8987: "Amazon AWS",
	15169: "Google", 396982: "Google Cloud", 19527: "Google Cloud",
	8075: "Microsoft Azure", 8068: "Microsoft Azure",
	14061: "DigitalOcean",
	16276: "OVH",
	24940: "Hetzner", 213230: "Hetzner",
	63949: "Akamai Linode",
	20473: "Vultr",
	51167: "Contabo",
	45102: "Alibaba Cloud", 37963: "Alibaba Cloud",
	132203: "Tencent Cloud", 45090: "Tencent Cloud",
	31898: "Oracle Cloud",
	12876: "Scaleway",
	60781: "Leaseweb", 28753: "Leaseweb",
	9009:   "M247",
	212238: "Datacamp",
	47583:  "Hostinger",
	8560:   "IONOS",
	36352:  "ColoCrossing",
	53667:  "FranTech (BuyVM)",
	62904:  "Eonix",
}

// hostingOrgWords catch providers by organisation name when the ASN is not in
// the table (providers own many ASNs). Lower-case substrings.
var hostingOrgWords = []string{
	"amazon", "digitalocean", "hetzner", "linode", "vultr", "choopa", "contabo", "ovh",
	"alibaba", "tencent", "oracle cloud", "scaleway", "leaseweb", "hostinger", "google cloud",
	"microsoft azure", "colocrossing",
}

// HostingProvider returns a provider name if asn/org is a known hosting or
// cloud network, else "".
func HostingProvider(asn uint32, org string) string {
	if name, ok := hostingASNs[asn]; ok {
		return name
	}
	lo := strings.ToLower(org)
	for _, w := range hostingOrgWords {
		if strings.Contains(lo, w) {
			return org
		}
	}
	return ""
}
