package geo

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/intel"
)

// DBIPBaseURL is where DB-IP publishes its free Lite databases (CC BY 4.0).
const DBIPBaseURL = "https://download.db-ip.com/free"

// DBIPFile is one DB-IP Lite database warden uses.
type DBIPFile struct {
	Edition  string // URL name, e.g. "dbip-country-lite"
	FileName string // local name, e.g. "dbip-country-lite.mmdb"
	TypeHint string // substring the database type must contain
}

// DBIPFiles are the databases enricher.geoip reads by default.
var DBIPFiles = []DBIPFile{
	{Edition: "dbip-country-lite", FileName: "dbip-country-lite.mmdb", TypeHint: "country"},
	{Edition: "dbip-asn-lite", FileName: "dbip-asn-lite.mmdb", TypeHint: "asn"},
}

// maxDownload bounds a decompressed database (country and ASN Lite files are
// tens of MB).
const maxDownload = 512 << 20

// UpdateDBIP downloads the DB-IP Lite databases into dir. DB-IP publishes
// monthly files part-way through the month, so it tries this month first and
// then last month. Each file is checked to be a readable database of the
// expected type before it atomically replaces the old one, so a bad download
// never breaks a running daemon. It returns the paths written.
func UpdateDBIP(ctx context.Context, client *http.Client, baseURL, dir string, now time.Time) ([]string, error) {
	if client == nil {
		client = intel.HTTPClient(5 * time.Minute)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var written []string
	var errs []error
	for _, f := range DBIPFiles {
		p, err := fetchDBIP(ctx, client, baseURL, dir, f, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Edition, err))
			continue
		}
		written = append(written, p)
	}
	return written, errors.Join(errs...)
}

func fetchDBIP(ctx context.Context, client *http.Client, baseURL, dir string, f DBIPFile, now time.Time) (string, error) {
	var lastErr error
	for _, month := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("%s/%s-%s.mmdb.gz", strings.TrimRight(baseURL, "/"), f.Edition, month.Format("2006-01"))
		p, err := download(ctx, client, url, dir, f)
		if err == nil {
			return p, nil
		}
		lastErr = err
		if !errors.Is(err, errNotPublished) {
			break
		}
	}
	return "", lastErr
}

var errNotPublished = errors.New("not published")

func download(ctx context.Context, client *http.Client, url, dir string, f DBIPFile) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "warden-geoip-update")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("%s: %w", url, errNotPublished)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	tmp, err := os.CreateTemp(dir, "."+f.FileName+".*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	n, err := io.Copy(tmp, io.LimitReader(zr, maxDownload+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	if n > maxDownload {
		return "", fmt.Errorf("%s: larger than %d bytes", url, maxDownload)
	}
	db, err := Open(tmp.Name())
	if err != nil {
		return "", fmt.Errorf("%s: downloaded file is not a usable database: %w", url, err)
	}
	typ := db.Type()
	_ = db.Close()
	if !strings.Contains(strings.ToLower(typ), f.TypeHint) {
		return "", fmt.Errorf("%s: database type %q, want a %s database", url, typ, f.TypeHint)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, f.FileName)
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", err
	}
	return dst, nil
}
