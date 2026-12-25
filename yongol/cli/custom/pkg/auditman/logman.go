package auditman

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// LogMan은 별도 mTLS로 접근한다. MsgMan 인증서나 시스템 신뢰 저장소로 대체하지 않는다.
type logConfig struct {
	URL      string   `yaml:"url"`
	CA       string   `yaml:"ca_file"`
	Cert     string   `yaml:"cert_file"`
	Key      string   `yaml:"key_file"`
	Services []string `yaml:"services"`
}

func (c logConfig) valid() bool {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "8443" || !strings.HasPrefix(u.Hostname(), "logman.") || !strings.HasSuffix(u.Hostname(), ".svc") || strings.Count(u.Hostname(), ".") != 2 || c.URL != "https://"+u.Host+"/v1/tail" {
		return false
	}
	return filepath.IsAbs(c.CA) && filepath.IsAbs(c.Cert) && filepath.IsAbs(c.Key) && len(c.Services) > 0 && identifier(c.Services...)
}

type logSummary struct {
	Count uint64    `json:"count"`
	Last  time.Time `json:"last"`
	Ref   string    `json:"ref"`
}
type logSample struct {
	service, ref string
	at           time.Time
	policy       int64
}

func (c logConfig) sample(raw []byte, now time.Time) logSample {
	var row struct {
		Time      string  `json:"timestamp"`
		Service   string  `json:"service"`
		Version   string  `json:"version"`
		Level     string  `json:"level"`
		Event     string  `json:"event"`
		Trace     string  `json:"trace_id"`
		Operation string  `json:"operation"`
		Result    string  `json:"result"`
		Reason    string  `json:"reason"`
		Duration  float64 `json:"duration_ms"`
	}
	// gap 행과 예상 밖 입력은 둘 다 공백으로 다룬다. 원문을 큐에 넣지 않는다.
	if !utf8.Valid(raw) || !decodeExact(raw, &row) || !slices.Contains(c.Services, row.Service) || !opaqueID.MatchString(row.Trace) || row.Duration < 0 || row.Duration > 86400000 {
		return logSample{}
	}
	at, err := time.Parse(time.RFC3339Nano, row.Time)
	if err != nil || at.After(now.Add(clockSkew)) || now.Sub(at) > time.Minute {
		return logSample{}
	}
	return logSample{service: row.Service, ref: digest("logman", row.Service, row.Trace), at: at.UTC()}
}

func (c logConfig) follow(ctx context.Context, out chan<- logSample, policy int64) {
	for ctx.Err() == nil {
		c.stream(ctx, out, &policy)
		select {
		case out <- logSample{policy: policy}:
		case <-ctx.Done():
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryAfter):
		}
	}
}

func (c logConfig) stream(ctx context.Context, out chan<- logSample, policy *int64) {
	ca, e := os.ReadFile(c.CA)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(ca) {
		return
	}
	cert, e := tls.LoadX509KeyPair(c.Cert, c.Key)
	if e != nil {
		return
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}, DisableCompression: true, ResponseHeaderTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	limited, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, e := http.NewRequestWithContext(limited, http.MethodGet, c.URL, nil)
	if e != nil {
		return
	}
	req.Header.Set("X-Logman-Renewal", "v1")
	watch := time.AfterFunc(time.Minute, cancel)
	defer watch.Stop()
	res, e := tr.RoundTrip(req)
	if e != nil {
		return
	}
	defer res.Body.Close()
	version, e := strconv.ParseInt(res.Header.Get("X-Roleman-Version"), 10, 64)
	if e != nil || version < 1 || version < *policy || len(res.Header.Values("X-Roleman-Version")) != 1 || res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-ndjson" {
		return
	}
	c.consume(limited, out, policy, res, version, watch)
}

func (c logConfig) consume(limited context.Context, out chan<- logSample, policy *int64, res *http.Response, version int64, watch *time.Timer) {
	var until time.Time
	h, x := res.Header.Values("X-Logman-Renewal"), res.Header.Values("X-Logman-Expires")
	if len(h)+len(x) > 0 {
		if len(h) != 1 || h[0] != "v1" || len(x) != 1 {
			return
		}
		ms, err := strconv.ParseInt(x[0], 10, 64)
		until = time.UnixMilli(ms)
		if err != nil || !resetExpiry(watch, until, time.Time{}) {
			return
		}
	}
	*policy = version
	scan := bufio.NewScanner(res.Body)
	scan.Buffer(make([]byte, 4096), 16<<10)
	for n := 0; n < 200 && scan.Scan(); {
		now := time.Now()
		if limited.Err() != nil {
			return
		}
		if !until.IsZero() {
			if !now.Before(until) {
				return
			}
			var keys map[string]json.RawMessage
			if json.Unmarshal(scan.Bytes(), &keys) != nil {
				return
			}
			if keys["renewed"] != nil || keys["expires_unix_ms"] != nil {
				var grant struct {
					Version int64 `json:"renewed"`
					Expiry  int64 `json:"expires_unix_ms"`
				}
				if !decodeExact(scan.Bytes(), &grant) || grant.Version != version {
					return
				}
				next := time.UnixMilli(grant.Expiry)
				if !resetExpiry(watch, next, until) {
					return
				}
				until = next
				continue
			}
		}
		n++
		row := c.sample(scan.Bytes(), now)
		row.policy = version
		select {
		case <-limited.Done():
			return
		case out <- row:
		}
	}
}

// 같은 연결의 제어행은 관측 자료나 센서 심박으로 계산하지 않는다.
func resetExpiry(watch *time.Timer, next, previous time.Time) bool {
	now := time.Now()
	if !next.After(now) || next.Sub(now) > 55*time.Second || !next.After(previous) {
		return false
	}
	if !previous.IsZero() && (!previous.After(now) || previous.Sub(now) > 15*time.Second) {
		return false
	}
	return watch.Reset(next.Sub(now))
}

// 보조 자료는 센서의 lastActivity나 독립 원장의 confirmed를 갱신하지 않는다.
func (m *monitor) drainLogs(now time.Time) error {
	for n := len(m.logs); n > 0; n-- {
		row := <-m.logs
		if row.policy > m.state.LogPolicy {
			m.state.LogPolicy = row.policy
			m.dirty = true
		}
		gap := row.service == "" || row.policy < m.state.LogPolicy || now.Sub(row.at) > time.Minute
		s := m.state.Logs[row.service]
		if !gap && (row.at.Before(s.Last) || row.at.Equal(s.Last) && s.Ref == row.ref) {
			continue
		}
		if err := m.cover("auditman", "logman", gap, now, now); err != nil {
			return err
		}
		if gap {
			continue
		}
		if m.state.Logs == nil {
			m.state.Logs = map[string]logSummary{}
		}
		s.Count++
		s.Last = row.at
		s.Ref = row.ref
		m.state.Logs[row.service] = s
		m.dirty = true
	}
	return nil
}
