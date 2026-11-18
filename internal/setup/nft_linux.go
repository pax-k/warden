//go:build linux

package setup

import nft "github.com/google/nftables"

// nftablesCheck lists inet tables over netlink: it fails when the kernel has
// no nf_tables or the caller lacks CAP_NET_ADMIN.
func nftablesCheck() error {
	c, err := nft.New()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	_, err = c.ListTablesOfFamily(nft.TableFamilyINet)
	return err
}
