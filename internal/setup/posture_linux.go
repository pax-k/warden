//go:build linux

package setup

import (
	"strconv"

	nft "github.com/google/nftables"
)

// nftChains lists every nftables chain with the google/nftables client the
// probe uses. Hook names are read per family: the same number is input in
// ip and ingress in netdev. It needs CAP_NET_ADMIN.
func nftChains() ([]NFTChain, error) {
	c, err := nft.New()
	if err != nil {
		return nil, err
	}
	defer c.CloseLasting()
	chains, err := c.ListChains()
	if err != nil {
		return nil, err
	}
	out := make([]NFTChain, 0, len(chains))
	for _, ch := range chains {
		if ch.Table == nil {
			continue
		}
		fam := familyName(ch.Table.Family)
		hook := ""
		if ch.Hooknum != nil {
			hook = hookName(fam, uint32(*ch.Hooknum))
		}
		out = append(out, NFTChain{Family: fam, Table: ch.Table.Name, Chain: ch.Name, Hook: hook})
	}
	return out, nil
}

func familyName(f nft.TableFamily) string {
	switch f {
	case nft.TableFamilyIPv4:
		return "ip"
	case nft.TableFamilyIPv6:
		return "ip6"
	case nft.TableFamilyINet:
		return "inet"
	case nft.TableFamilyARP:
		return "arp"
	case nft.TableFamilyBridge:
		return "bridge"
	case nft.TableFamilyNetdev:
		return "netdev"
	}
	return "family " + strconv.Itoa(int(f))
}
