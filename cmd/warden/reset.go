package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/setup"
)

func resetCmd(cfgPath *string) *cobra.Command {
	var forImage bool
	cmd := &cobra.Command{
		Use:   "reset --for-image",
		Short: "Clear this host's state before snapshotting it as an image",
		Long: `reset --for-image prepares an installed server to be saved as an image, so
every clone starts like a new install. Stop the services first.

It removes the store, the host id, warden.yaml and its backups (the
never-touch list init seeded with this host's addresses and sessions is in
it), and the dashboard token in warden.env. It keeps conf.d, rules.d,
approved drafts, init.env, the rest of warden.env and downloaded intel and
GeoIP data. It enables warden-firstboot.service: on a clone's first boot it
runs "warden init --write" with the settings in /etc/warden/init.env and
disables itself, and the daemon makes a new host id.

The snapshot recipe:
  systemctl stop warden warden-enforcer
  warden reset --for-image
  cloud-init clean --logs     # if the image uses cloud-init
  then power off and take the snapshot`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !forImage {
				return errors.New("reset needs --for-image (it deletes this host's warden config and state)")
			}
			removed, err := setup.ResetForImage(setup.Host(), *cfgPath)
			w := cmd.OutOrStdout()
			for _, r := range removed {
				fmt.Fprintln(w, "removed", r)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(w, "ready for a snapshot: warden-firstboot.service writes a new config on the next boot")
			return nil
		},
	}
	cmd.Flags().BoolVar(&forImage, "for-image", false, "required: confirms the host is being made into an image")
	return cmd
}
