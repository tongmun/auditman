package auditman

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndependentOutage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	emergency := t.TempDir()
	m := newMonitor(t, path)
	m.operator = "operator"
	key := digest("independent", "probe")
	transition := func(recovered bool) {
		t.Helper()
		if err := m.reconcile(key, "outage", recovered, noon); err != nil {
			t.Fatal(err)
		}
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
		if err := m.emergency(emergency); err != nil {
			t.Fatal(err)
		}
	}
	transition(false)
	id := m.state.Episodes[key]
	m = newMonitor(t, path)
	m.operator = "operator"
	transition(false)
	transition(true)
	transition(true)
	list, err := os.ReadDir(emergency)
	if err != nil || len(list) != 1 || list[0].Name() != id+".json" {
		t.Fatal("긴급 인계 중복 또는 누락")
	}
	data, err := os.ReadFile(filepath.Join(emergency, list[0].Name()))
	if err != nil || strings.Contains(string(data), "payload") || !strings.Contains(string(data), `"resolved":false`) || !strings.Contains(string(data), `"reason":"outage"`) {
		t.Fatal("인계 정보 오류")
	}
	r := m.drain(t)
	expect(t, "복구 정산", r, "msgman open", "msgman recovered")
	if r[0].Incident != id || r[1].Incident != id {
		t.Fatal("다른 사건으로 정산")
	}
}

func TestReconcileOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	m := newMonitor(t, path)
	m.operator = "operator"
	a := auditSummary{acceptedAt: noon, expected: map[string]bool{}, received: map[string]bool{}}
	check := func(at time.Time, down bool) {
		t.Helper()
		if err := m.compareSummary("item", a, time.Minute, down, at); err != nil {
			t.Fatal(err)
		}
	}
	later := noon.Add(2 * time.Minute)
	check(later, false)
	expect(t, "전역 무구독", m.drain(t))
	a.expected = map[string]bool{"one": true, "two": true}
	a.received["one"] = true
	check(noon, false)
	check(later, true)
	expect(t, "단순 지연 및 전체 장애", m.drain(t))
	check(later, false)
	r := m.drain(t)
	expect(t, "선별 누락 의심", r, "msgman open")
	if r[0].Reason != "selective_missing" {
		t.Fatal(r[0].Reason)
	}
	id := r[0].Incident
	h := m.state.Cases[id]
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	m = newMonitor(t, path)
	m.operator = "operator"
	check(later, false)
	expect(t, "재시작 후 중복 없음", m.drain(t))
	m.confirmCase(id, "operator", h.Report, true, true)
	if m.state.Cases[id].Resolved {
		t.Fatal("복구 전 종결")
	}
	a.received["two"] = true
	check(later, false)
	check(later, false)
	r = m.drain(t)
	expect(t, "복구 한 번", r, "msgman recovered")
	if r[0].Incident != id {
		t.Fatal("사건 번호 변경")
	}
	next := m.state.Cases[id]
	m.confirmCase(id, "operator", h.Report, true, true)
	m.confirmCase(id, "other", next.Report, true, true)
	m.confirmCase(id, "operator", next.Report, false, true)
	if next.Taken || next.Resolved {
		t.Fatal("과거 보고·타 운영자·선행 인수 없는 종결")
	}
	m.confirmCase(id, "operator", next.Report, true, false)
	if !next.Taken || next.Resolved {
		t.Fatal("운영자 인수와 해결 혼동")
	}
	m.confirmCase(id, "operator", next.Report, false, true)
	if !next.Resolved {
		t.Fatal("정상 해결 누락")
	}
}

func TestPollingDelayAndMissingReceipt(t *testing.T) {
	m := newMonitor(t, filepath.Join(t.TempDir(), "state"))
	m.operator = "operator"
	// 접수는 발행 측, 인수는 각 수신 측의 독립 증거다. 알림 손실은 증거가 아니다.
	a := auditSummary{
		acceptedAt: noon, expected: map[string]bool{"one": true, "two": true},
		received: map[string]bool{"one": true}, deferredUntil: noon.Add(2 * time.Minute),
	}
	check := func(key string, elapsed time.Duration) {
		t.Helper()
		if err := m.compareSummary(key, a, time.Minute, false, noon.Add(elapsed)); err != nil {
			t.Fatal(err)
		}
	}
	check("polled", 90*time.Second)
	expect(t, "재조회 유예", m.drain(t))
	a.received["two"] = true
	check("polled", 2*time.Minute)
	expect(t, "통지 없이 원장 조회로 인수", m.drain(t))
	delete(a.received, "two")
	check("overdue", 2*time.Minute)
	r := m.drain(t)
	expect(t, "기한 뒤에도 수신 측 증거 없음", r, "msgman open")
	if r[0].Reason != "selective_missing" {
		t.Fatal("일부 인수 누락이 드러나지 않음")
	}
	a.received["two"] = true
	check("overdue", 3*time.Minute)
	check("overdue", 4*time.Minute)
	recovered := m.drain(t)
	expect(t, "늦은 인수 한 번 정산", recovered, "msgman recovered")
	if recovered[0].Incident != r[0].Incident {
		t.Fatal("사건 번호 변경")
	}
}

func TestUnauthorizedEscalation(t *testing.T) {
	m := newMonitor(t, filepath.Join(t.TempDir(), "state"))
	m.operator = "operator"
	a := auditSummary{acceptedAt: noon, expected: map[string]bool{"one": true}, collectionGap: map[string]bool{"one": true}}
	check := func() {
		t.Helper()
		if err := m.compareSummary("item", a, time.Minute, false, noon.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	check()
	gap := m.drain(t)
	if len(gap) != 1 || gap[0].Reason != "receipt_gap" {
		t.Fatal("증거 공백을 누락으로 오판")
	}
	a.collectionGap = nil
	check()
	r := m.drain(t)
	expect(t, "수집 복구와 기한 초과", r, "msgman recovered", "msgman open")
	id := r[1].Incident
	a.received = map[string]bool{"one": true}
	a.revoked = map[string]bool{"one": true}
	check()
	h := m.state.Cases[id]
	m.confirmCase(id, "operator", h.Report, true, false)
	if h.Taken {
		t.Fatal("접수 이전 인수 처리")
	}
	r = m.drain(t)
	expect(t, "철회 뒤 인수", r, "msgman repeated")
	if r[0].Incident != id || r[0].Reason != "unauthorized" || h.Reason != "unauthorized" {
		t.Fatal("기존 누락에 권한 위반이 가려짐")
	}
	m.confirmCase(id, "operator", h.Report, true, true)
	m.confirmCase(id, "operator", h.Report, true, true)
	if !h.Taken || h.Resolved {
		t.Fatal("인수와 해결 동시 처리")
	}
	m.confirmCase(id, "operator", h.Report, false, true)
	if !h.Resolved {
		t.Fatal("권한 위반 후속 확인을 종결할 수 없음")
	}
	check()
	a.revoked = nil
	check()
	expect(t, "해결된 동일 증거 재전달", m.drain(t))
}
