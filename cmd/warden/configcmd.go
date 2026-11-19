package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
)

func configCmd(cfgPath *string) *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "Inspect the merged config"}
	c.AddCommand(&cobra.Command{
		Use:   "explain",
		Short: "Print the merged config with the source of each value",
		Long: `explain merges the config the way the daemon does: the base profile, the
profiles warden.yaml names, /etc/warden/conf.d/*.yaml in name order, then
warden.yaml. Maps merge, a later value wins, lists append, and a value
tagged !replace replaces the earlier ones. Each value is printed with the
file it came from. Defaults the daemon fills in for missing keys are not
shown; "warden check" validates the result.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, layers, err := config.Explain(*cfgPath)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintln(w, "# merged from, in order (later wins):")
			for i, l := range layers {
				fmt.Fprintf(w, "#   %d. %s\n", i+1, l.Source)
			}
			_, err = w.Write(out)
			return err
		},
	})
	return c
}
