package auditman

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogManSupplement(t *testing.T) {
	cfg := logConfig{URL: "https://logman.logman.svc:8443/v1/tail", CA: "/ca", Key: "/key", Cert: "/cert", Services: []string{"demo"}}
	if !cfg.valid() {
		t.Fatal("내부 주소 거부")
	}
	for _, bad := range []string{"http://logman.logman.svc:8443/v1/tail", "https://logman.example.com:8443/v1/tail", cfg.URL + "?scope=all"} {
		copy := cfg
		copy.URL = bad
		if copy.valid() {
			t.Fatal("허용되지 않은 주소")
		}
	}
	now := time.Now().UTC()
	trace := "00000000000000000000000000000101"
	line := fmt.Sprintf(`{"timestamp":"%s","service":"demo","version":"1.0.0","level":"info","event":"synthetic","trace_id":"%s","operation":"check","result":"ok","reason":"omitted","duration_ms":2}`, stamp(now), trace)
	for _, bad := range []string{strings.Replace(line, "demo", "other", 1), strings.Replace(line, trace, "bad", 1), strings.Replace(line, stamp(now), stamp(now.Add(-2*time.Minute)), 1), strings.Replace(line, "{", `{"event":"other",`, 1), `{"gap":{"reason":"no_data"}}`} {
		if cfg.sample([]byte(bad), now).service != "" {
			t.Fatal("잘못된 자료 허용")
		}
	}
	evt := cfg.sample([]byte(line), now)
	evt.policy = 2
	q := make(chan logSample, 8)
	m := newMonitor(t, filepath.Join(t.TempDir(), "state"))
	m.logs = q
	q <- evt
	q <- evt
	if m.drainLogs(now) != nil || m.save() != nil {
		t.Fatal("저장 실패")
	}
	last := m.state.Logs["demo"]
	if last.Count != 1 || last.Ref != "ed27c2634fa13157f56ce76dbb23e172" || len(m.lastActivity) != 0 || !m.confirmed.IsZero() {
		t.Fatal("보조 근거 분리 오류")
	}
	data, err := os.ReadFile(m.path)
	if err != nil || strings.Contains(string(data), trace) || strings.Contains(string(data), "omitted") {
		t.Fatal("원문 저장")
	}
	prev := evt
	prev.policy = 1
	q <- prev
	q <- logSample{}
	if m.drainLogs(now) != nil || len(m.state.Gaps) != 1 || len(m.state.Outbox) != 1 {
		t.Fatal("공백 누락 또는 중복")
	}
	q <- evt
	if m.drainLogs(now) != nil || len(m.state.Gaps) != 1 {
		t.Fatal("재전송으로 공백 해소")
	}
	evt.at = now.Add(time.Second)
	q <- evt
	if m.drainLogs(evt.at) != nil || len(m.state.Gaps) != 0 || len(m.state.Outbox) != 2 {
		t.Fatal("공백 복구 실패")
	}
}
