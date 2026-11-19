package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/eval"
	"github.com/pax-k/warden/internal/store"
)

func evalCmd(cfgPath *string) *cobra.Command {
	var (
		corpus, root, from, keep, thresholds string
		jev, analyst, asJSON, noForecast     bool
	)
	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Measure the models on labelled incidents: accuracy, false positives, calibration, latency, cost",
		Long: `eval replays the labelled corpus (testdata/eval/corpus.yaml) through the
models you opt into, then compares each model's latest judgement of each
labelled incident with its label. It reports accuracy, the false-positive
rate, recall, calibration (Brier score and expected calibration error),
latency and cost, and how many labels it used. It also replays a distributed
SSH spray and a busy benign hour through the Go forecaster (detector.baseline).

Every model call is opt-in: --jev scores with scorer.jev (TYPESAFE_API_KEY),
--analyst assesses with the configured analyst (its API key). Without them
eval calls nothing outside this machine.

--from measures an existing store instead (a copy of a lab host's warden.db,
with operator labels from the dashboard or "warden ctl mark"): no replay, no
model calls.

It writes the thresholds file the cascade reads (--thresholds) for the scorer
when the scorer was measured.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			db := from
			if db == "" {
				cfg, err := config.Load(*cfgPath)
				if err != nil {
					return err
				}
				if jev && cfg.Scorer.Module == "" {
					cfg.Scorer.Module = "scorer.jev"
				}
				if analyst && cfg.Analyst.Module == "" {
					cfg.Analyst.Module = "analyst.anthropic"
				}
				c, err := eval.LoadCorpus(corpus, root)
				if err != nil {
					return err
				}
				db = keep
				if db == "" {
					dir, err := os.MkdirTemp("", "warden-eval-")
					if err != nil {
						return err
					}
					defer os.RemoveAll(dir)
					db = filepath.Join(dir, "eval.db")
				}
				if _, err := eval.Replay(ctx, cfg, c, db, eval.Options{Jev: jev, Analyst: analyst}); err != nil {
					return err
				}
			}
			st, err := store.Open(db, store.Options{})
			if err != nil {
				return err
			}
			rep, err := eval.Measure(ctx, st)
			st.Close()
			if err != nil {
				return err
			}
			// The forecaster needs a config and replays series of its own;
			// measuring a copied store (--from) does not.
			if !noForecast && from == "" {
				cfg, err := config.Load(*cfgPath)
				if err != nil {
					return err
				}
				if rep.Forecaster, err = eval.RunForecast(ctx, cfg); err != nil {
					return fmt.Errorf("forecaster: %w", err)
				}
			}
			// The scorer version with the most samples gets the file; with
			// several, say which one.
			var best *eval.Candidate
			for i, c := range rep.Candidates {
				if strings.HasPrefix(c.By, "scorer:") && c.Metrics.N > 0 && (best == nil || c.Metrics.N > best.Metrics.N) {
					best = &rep.Candidates[i]
				}
			}
			if thresholds != "" && best != nil {
				if err := eval.WriteThresholds(thresholds, eval.ComputeThresholds(*best, time.Now())); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s for %s %s (%d labels)\n", thresholds, best.By, best.ModelVersion, best.Metrics.N)
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			printEval(cmd, rep)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&corpus, "corpus", "testdata/eval/corpus.yaml", "the labelled corpus")
	f.StringVar(&root, "root", ".", "where the corpus's relative input paths start")
	f.StringVar(&from, "from", "", "measure this store's decision log and labels instead of replaying")
	f.StringVar(&keep, "keep", "", "keep the replayed store at this path")
	f.StringVar(&thresholds, "thresholds", "eval-thresholds.yaml", `the thresholds file to write for the scorer ("" writes none)`)
	f.BoolVar(&jev, "jev", false, "score with scorer.jev (calls TypeSafe's API)")
	f.BoolVar(&analyst, "analyst", false, "assess with the configured analyst (calls its provider)")
	f.BoolVar(&noForecast, "no-forecaster", false, "skip the forecaster series (always skipped with --from)")
	f.BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func printEval(cmd *cobra.Command, rep *eval.Report) {
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "labelled incidents: %d (%d malicious, %d benign)\n\n", rep.Labelled, rep.Malicious, rep.Benign)
	if len(rep.Candidates) == 0 {
		fmt.Fprintln(w, "no model judged a labelled incident (use --jev or --analyst)")
	} else {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MODEL\tVERSION\tN\tACCURACY\tFPR\tRECALL\tBRIER\tECE\tERRORS\tP50 ms\tP95 ms\tCOST")
		for _, c := range rep.Candidates {
			m := c.Metrics
			fmt.Fprintf(tw, "%s\t%s\t%d\t%.2f\t%s\t%s\t%.3f\t%.3f\t%d\t%d\t%d\t%s\n", c.By, c.ModelVersion, m.N, m.Accuracy,
				opt(m.FPR, "%.2f"), opt(m.Recall, "%.2f"), m.Brier, m.ECE, m.Errors, m.LatencyP50, m.LatencyP95, opt(m.CostUSD, "$%.4f"))
		}
		tw.Flush()
	}
	if f := rep.Forecaster; f != nil {
		fmt.Fprintf(w, "\nforecaster (detector.baseline): spray caught: %v; false alarm on a busy hour: %v; during warm-up: %v\n",
			f.SprayCaught, f.BusyAlarm, f.WarmupAlarm)
	}
}

func opt(v *float64, format string) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf(format, *v)
}
