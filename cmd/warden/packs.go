package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/packs/gen/nuclei"
)

func packsCmd() *cobra.Command {
	var dir, release, out string
	var benign []string
	gen := &cobra.Command{
		Use:   "nuclei",
		Short: "Generate a path-probe pack with CVE labels from nuclei-templates (offline)",
		Long: `Reads the HTTP CVE templates of an unpacked nuclei-templates release (MIT),
checks every file against its templates-checksum.txt, and writes a rule pack
(id nuclei-cves, mode monitor) whose path-probe patterns are the templates'
literal paths, labelled with their CVE ids. Paths that are too generic, or that
appear in the benign traffic given with --benign, are left out. Templates are
read, never run.

  curl -L https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.1.tar.gz | tar -xz
  warden packs gen nuclei --templates nuclei-templates-10.5.1 --release v10.5.1 --out nuclei-cves.yaml`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, st, err := nuclei.Generate(nuclei.Options{Dir: dir, Release: release, Benign: benign})
			if err != nil {
				return err
			}
			if _, err := packs.Parse(b, out, false); err != nil {
				return fmt.Errorf("generated pack does not validate (a bug): %w", err)
			}
			if err := os.WriteFile(out, b, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d CVE templates, %d distinct paths: kept %d patterns (%d from KEV templates) for %d CVEs; dropped %d too generic, %d generic payloads, %d seen in benign traffic; %d templates had no literal path\nwrote %s\n",
				st.Templates, st.Paths, st.Kept, st.KEV, st.CVEs, st.TooGeneric, st.Payload, st.Benign, st.NoPath, out)
			return nil
		},
	}
	gen.Flags().StringVar(&dir, "templates", "", "unpacked nuclei-templates release (required)")
	gen.Flags().StringVar(&release, "release", "", "its tag, e.g. v10.5.1; becomes the pack version (required)")
	gen.Flags().StringVar(&out, "out", "nuclei-cves.yaml", "pack file to write")
	gen.Flags().StringSliceVar(&benign, "benign", nil, "benign access logs (.log or .log.gz); matching paths are dropped")
	_ = gen.MarkFlagRequired("templates")
	_ = gen.MarkFlagRequired("release")

	g := &cobra.Command{Use: "gen", Short: "Generate rule packs from other sources"}
	g.AddCommand(gen)
	c := &cobra.Command{Use: "packs", Short: "Rule pack tools"}
	c.AddCommand(g)
	return c
}
