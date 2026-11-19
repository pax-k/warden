//go:build linux

package setup

import (
	"fmt"
	"slices"
	"time"

	nft "github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// probeTable is the scratch table the nftables probe creates and deletes.
// No other table is touched.
const probeTable = "warden_probe"

// nftablesProbe checks that the kernel can hold warden's bans. If the inet
// table actuator.nftables uses exists it checks, read-only, that its chain
// and timeout sets are there. Otherwise it creates inet warden_probe with a
// timeout set and deletes it again. It needs CAP_NET_ADMIN.
func nftablesProbe(table string) (string, error) {
	c, err := nft.New()
	if err != nil {
		return "", err
	}
	defer c.CloseLasting()
	tables, err := c.ListTablesOfFamily(nft.TableFamilyINet)
	if err != nil {
		return "", err
	}
	for _, t := range tables {
		if t.Name == table {
			return checkWardenTable(c, t)
		}
	}

	t := c.AddTable(&nft.Table{Family: nft.TableFamilyINet, Name: probeTable})
	set := &nft.Set{Table: t, Name: "probe4", KeyType: nft.TypeIPAddr, HasTimeout: true, Timeout: time.Minute}
	if err := c.AddSet(set, nil); err != nil {
		return "", err
	}
	if err := c.Flush(); err != nil {
		return "", fmt.Errorf("cannot create a table with a timeout set: %w", err)
	}
	c.DelTable(t)
	if err := c.Flush(); err != nil {
		return "", fmt.Errorf("created inet %s but could not delete it (remove it with: nft delete table inet %s): %w", probeTable, probeTable, err)
	}
	return "created and removed inet " + probeTable + " with a timeout set", nil
}

func checkWardenTable(c *nft.Conn, t *nft.Table) (string, error) {
	chains, err := c.ListChainsOfTableFamily(nft.TableFamilyINet)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(chains, func(ch *nft.Chain) bool { return ch.Table.Name == t.Name && ch.Name == "prerouting" }) {
		return "", fmt.Errorf("inet %s has no prerouting chain: restart warden-enforcer to rebuild it", t.Name)
	}
	sets, err := c.GetSets(t)
	if err != nil {
		return "", err
	}
	for _, name := range []string{"blocked4", "blocked6"} {
		i := slices.IndexFunc(sets, func(s *nft.Set) bool { return s.Name == name })
		if i < 0 {
			return "", fmt.Errorf("inet %s has no set %s: restart warden-enforcer to rebuild it", t.Name, name)
		}
		if !sets[i].HasTimeout {
			return "", fmt.Errorf("set %s in inet %s has no timeouts: bans would never expire", name, t.Name)
		}
	}
	return "inet " + t.Name + " has its prerouting chain and timeout sets blocked4 and blocked6", nil
}

// datapathProbe dumps links and qdiscs over rtnetlink. It needs no
// privilege.
func datapathProbe() ([]Hook, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	links, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: rtmGetLink, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, ifinfomsgLen),
	})
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	qdiscs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: rtmGetQdisc, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, tcmsgLen),
	})
	if err != nil {
		return nil, fmt.Errorf("list qdiscs: %w", err)
	}
	return parseDatapath(links, qdiscs)
}
