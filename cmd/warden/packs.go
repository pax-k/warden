package main

import (
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/packs/gen/nuclei"
	"github.com/pax-k/warden/internal/packs/gen/sigma"
	yaragen "github.com/pax-k/warden/internal/packs/gen/yara"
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

	var ydir, yref, ysrc, yout string
	ygen := &cobra.Command{
		Use:   "yara",
		Short: "Vendor a curated third-party YARA rule set as a pack with engine yr (offline)",
		Long: `Reads one curated rule set (signature-base, reversinglabs or bartblaze),
unpacked at a pinned commit, keeps the rules warden lists for it whose meta
licence is the set's (MIT or DRL 1.1), and writes a pack in monitor with
engine: yr. make yara-packs downloads the pinned archives, checks their
sha256 and runs this for each set. Rules are read, never run.`,
		Example: `  warden packs gen yara --source bartblaze --dir Yara-rules-5cc871d8 --ref 5cc871d82361de8a80d387ec8bbd01fe4258b4a9 --out packs/yara-bartblaze.yaml`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, st, err := yaragen.Generate(ysrc, ydir, yref)
			if err != nil {
				return err
			}
			if _, err := packs.Parse(b, yout, false); err != nil {
				return fmt.Errorf("generated pack does not validate (a bug): %w", err)
			}
			if err := os.WriteFile(yout, b, 0o644); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			for _, r := range slices.Sorted(maps.Keys(st.Dropped)) {
				fmt.Fprintf(w, "dropped  %s: %s\n", r, st.Dropped[r])
			}
			fmt.Fprintf(w, "kept %d rules, dropped %d; wrote %s\n", len(st.Kept), len(st.Dropped), yout)
			return nil
		},
	}
	ygen.Flags().StringVar(&ysrc, "source", "", "signature-base, reversinglabs or bartblaze (required)")
	ygen.Flags().StringVar(&ydir, "dir", "", "the set, unpacked at --ref (required)")
	ygen.Flags().StringVar(&yref, "ref", "", "the commit it was unpacked from (required)")
	ygen.Flags().StringVar(&yout, "out", "", "pack file to write (required)")
	for _, f := range []string{"source", "dir", "ref", "out"} {
		_ = ygen.MarkFlagRequired(f)
	}

	g := &cobra.Command{Use: "gen", Short: "Generate rule packs from other sources"}
	g.AddCommand(gen, ygen)
	c := &cobra.Command{Use: "packs", Short: "Rule pack tools"}
	c.AddCommand(g)
	return c
}

// importCmd is `warden rules import sigma`.
func importCmd() *cobra.Command {
	var out, id, mapping string
	var propose bool
	sig := &cobra.Command{
		Use:   "sigma PATH",
		Short: "Convert Sigma rules (a file or directory) into a rule pack (offline)",
		Long: `Converts Sigma detection and correlation rules for category webserver and
product linux (service sshd, auth or syslog) into a warden rule pack in monitor
mode. A detection becomes a threshold rule whose "when" is the Sigma condition;
correlation rules become event_count, value_count, temporal or temporal_ordered
rules. Field names are mapped (see --mapping). Anything that cannot be
translated faithfully (keyword searches, unmapped fields, unsupported
modifiers or log sources) is reported and left out, never guessed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := sigma.LoadMapping(mapping)
			if err != nil {
				return err
			}
			res, err := sigma.Convert(args[0], sigma.Options{PackID: id, Mapping: m, Propose: propose})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			for _, s := range res.Skipped {
				fmt.Fprintf(w, "skipped  %s: %s: %s\n", s.File, s.Rule, s.Reason)
			}
			if res.Pack == nil {
				return fmt.Errorf("no rule could be converted (%d skipped)", len(res.Skipped))
			}
			if _, err := packs.Parse(res.Pack, out, false); err != nil {
				return fmt.Errorf("converted pack does not validate (a converter bug, please report): %w", err)
			}
			if err := os.WriteFile(out, res.Pack, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(w, "converted %d rules, skipped %d; wrote %s (mode monitor: backtest it with warden rules test --pack %s)\n", len(res.Converted), len(res.Skipped), out, out)
			return nil
		},
	}
	sig.Flags().StringVar(&out, "out", "sigma-import.yaml", "pack file to write")
	sig.Flags().StringVar(&id, "id", "sigma-import", "pack id")
	sig.Flags().StringVar(&mapping, "mapping", "", "YAML field mapping merged over the defaults: {webserver: {sigma-field: warden-field}, linux: {...}}")
	sig.Flags().BoolVar(&propose, "propose", false, "detections propose block_ip on src_ip (default: alert only)")
	c := &cobra.Command{Use: "import", Short: "Convert rules from other formats into a pack"}
	c.AddCommand(sig)
	return c
}
