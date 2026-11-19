package baseline

import (
	"context"
	"errors"
	"math"
	"slices"
)

// Forecaster predicts the expected range of the next point(s) of a series
// of per-minute values, oldest first. The default is pure Go (EWMA); a time
// series foundation model in a sidecar can stand in for it later (P1b,
// #177), which is why this is an interface.
type Forecaster interface {
	// Forecast returns the expected range for the next horizon points.
	Forecast(ctx context.Context, series []float64, horizon int) (lo, hi []float64, err error)
}

// EWMA forecasts with an exponentially weighted mean and a robust spread:
// the median absolute deviation of the recent residuals, scaled to a
// standard deviation (×1.4826) and multiplied by K, so one burst in the
// history does not widen the range much. Floor keeps the range from
// collapsing on a flat series (a quiet host would otherwise flag 1 after 0).
type EWMA struct {
	Alpha float64 // smoothing of the mean (0..1]; default 0.1
	K     float64 // width of the range in robust standard deviations; default 4
	Floor float64 // least half-width of the range; default 2
}

// Forecast implements Forecaster.
func (f EWMA) Forecast(_ context.Context, series []float64, horizon int) (lo, hi []float64, err error) {
	if len(series) == 0 || horizon < 1 {
		return nil, nil, errors.New("baseline: an empty series has no forecast")
	}
	alpha, k, floor := f.Alpha, f.K, f.Floor
	if alpha <= 0 || alpha > 1 {
		alpha = 0.1
	}
	if k <= 0 {
		k = 4
	}
	if floor <= 0 {
		floor = 2
	}
	mean := series[0]
	res := make([]float64, 0, len(series))
	for _, v := range series[1:] {
		res = append(res, math.Abs(v-mean)) // residual against the forecast made before v
		mean += alpha * (v - mean)
	}
	spread := floor
	if len(res) > 0 {
		spread = max(floor, k*1.4826*median(res))
	}
	lo, hi = make([]float64, horizon), make([]float64, horizon)
	for i := range horizon {
		lo[i], hi[i] = max(0, mean-spread), mean+spread
	}
	return lo, hi, nil
}

func median(xs []float64) float64 {
	s := slices.Clone(xs)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}
