package auditman

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fileAudit(t *testing.T) (auditConfig, string) {
	t.Helper()
	c := auditConfig{Operator: "watch-operator", EvidenceDir: t.TempDir(), EmergencyDir: t.TempDir(), Grace: time.Minute}
	return c, quietBaseline + fmt.Sprintf(`
msgman_audit:
  operator: %s
  evidence_dir: %q
  emergency_dir: %q
  grace: 1m
`, c.Operator, c.EvidenceDir, c.EmergencyDir)
}

func writeBatch(t *testing.T, c auditConfig, at time.Time, down bool, operators []confirmation, both bool) {
	t.Helper()
	key, one, two := digest("publisher", "message"), digest("one"), digest("two")
	got := []string{one}
	if both {
		got = append(got, two)
	}
	rows := map[string]any{
		"probe":     []probe{{down}},
		"publisher": []acceptance{{key, stamp(at.Add(-time.Hour))}},
		"authority": []audience{{key, []string{one, two}, []string{}, true}},
		"receiver":  []receipt{{key, got, []string{}}},
		"operator":  operators,
	}
	for name, items := range rows {
		data, err := json.Marshal(fields{"synthetic": true, "at": stamp(at), "rows": items})
		if err != nil || writeSnapshot(filepath.Join(c.EvidenceDir, name+".json"), data) != nil {
			t.Fatal("합성 증거 기록 실패")
		}
	}
}

func TestAuditFileContract(t *testing.T) {
	cfg, yaml := fileAudit(t)
	for _, s := range []string{
		quietBaseline + "msgman_audit: null\n",
		strings.Replace(yaml, "grace: 1m", "grace: 0s", 1),
		strings.Replace(yaml, cfg.Operator, "", 1),
		strings.Replace(yaml, cfg.EmergencyDir, cfg.EvidenceDir, 1),
		yaml + "---\nservices: []\n",
	} {
		if _, err := parseBaseline([]byte(s)); err == nil {
			t.Fatal("잘못된 설정으로 실행 허용")
		}
	}
	b, err := parseBaseline([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openMonitor(filepath.Join(cfg.EvidenceDir, "state"), b); err == nil {
		t.Fatal("증거 폴더에 감사맨 상태 기록 허용")
	}
	m, err := openMonitor(filepath.Join(t.TempDir(), "state"), b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Second)
	writeBatch(t, cfg, now, false, []confirmation{}, false)
	m.mustTick(t, now)
	r := m.drain(t)
	if len(r) != 1 || r[0].Reason != "selective_missing" {
		t.Fatal("선별 누락 검출 실패")
	}
	writeBatch(t, cfg, now.Add(-time.Second), false, []confirmation{}, true)
	m.mustTick(t, now)
	r = m.drain(t)
	if len(r) != 1 || r[0].Reason != "evidence_gap" {
		t.Fatal("과거 자료로 복구를 인정함")
	}
	path := filepath.Join(cfg.EvidenceDir, "receiver.json")
	data, _ := os.ReadFile(path)
	for _, body := range []string{
		strings.Replace(string(data), `"rows":`, `"body":"do-not-copy","rows":`, 1),
		strings.Replace(string(data), `"rows":`, `"rows":[],"rows":`, 1),
		strings.Replace(string(data), `"synthetic":true`, `"synthetic":false`, 1),
		strings.Replace(string(data), digest("one"), "raw-name", 1),
	} {
		if err := writeSnapshot(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.read(); err == nil {
			t.Fatal("계약 밖 원장 허용")
		}
	}
}

func TestServeFileAuditOfflineRecovery(t *testing.T) {
	c, base := fileAudit(t)
	b := startBus(t, base)
	addr := os.Getenv("TONGMUN_CLIENT_URL")
	t.Setenv("TONGMUN_CLIENT_URL", "wss://127.0.0.1:1/ws")
	writeBatch(t, c, time.Now(), true, []confirmation{}, true)
	stop := serving(t)
	await := func(predicate func(handoff) bool) (string, handoff) {
		t.Helper()
		end := time.Now().Add(8 * time.Second)
		for time.Now().Before(end) {
			files, _ := filepath.Glob(filepath.Join(c.EmergencyDir, "*.json"))
			if len(files) > 1 {
				t.Fatal("중복 긴급 인계")
			}
			if len(files) == 1 {
				data, _ := os.ReadFile(files[0])
				var h handoff
				if json.Unmarshal(data, &h) == nil && predicate(h) {
					return strings.TrimSuffix(filepath.Base(files[0]), ".json"), h
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("기대한 인계 상태가 아님")
		return "", handoff{}
	}
	id, initial := await(func(h handoff) bool { return h.Reason == "outage" && h.Status == "open" && !h.Accepted })
	stop()
	if initial.HandedAt.IsZero() {
		t.Fatal("독립 긴급 인계 시각 누락")
	}
	when := time.Now()
	writeBatch(t, c, when, true, []confirmation{{id, initial.Report, c.Operator, "taken", stamp(when)}}, true)
	stop = serving(t)
	await(func(h handoff) bool { return h.Taken && !h.Resolved && !h.Accepted })
	stop()
	t.Setenv("TONGMUN_CLIENT_URL", addr)
	writeBatch(t, c, time.Now(), false, []confirmation{}, true)
	stop = serving(t)
	b.want("publish msgman open", "publish msgman recovered")
	nextID, current := await(func(h handoff) bool { return h.Accepted && !h.Taken && h.Status == "recovered" })
	stop()
	if id != nextID || initial.Report == current.Report {
		t.Fatal("사건과 보고 번호 혼동")
	}
	b.mu.Lock()
	frame := b.accepted[current.Report]
	b.mu.Unlock()
	if frame["recipient"] != c.Operator || frame["kind"] != "report" {
		t.Fatal("지정 수신자 누락")
	}
	confirm := func(step, report string) {
		now := time.Now()
		writeBatch(t, c, now, false, []confirmation{{id, report, c.Operator, step, stamp(now)}}, true)
		stop = serving(t)
	}
	confirm("taken", current.Report)
	await(func(h handoff) bool { return h.Taken && !h.Resolved })
	stop()
	confirm("resolved", current.Report)
	await(func(h handoff) bool { return h.Resolved && h.Taken })
	stop()
	b.quiet()
}
