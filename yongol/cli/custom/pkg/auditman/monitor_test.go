package auditman

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"

	"auditman/internal/tangdown/cli/services/policy"
)

func TestStoredContentAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(path, []byte(releaseSample), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s := service{
		Name: "demo", Publishers: map[string]string{"integrity": "sensor"}, Silence: time.Hour,
		BaselinePath: path, BaselineSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(releaseSample))),
		readFixture: func(id string) ([]byte, error) {
			calls++
			return []byte(`{"format":"html","body":"sample-only <iframe></iframe>"}`), nil
		},
	}
	base := &baseline{Services: []service{s}}
	m, err := openMonitor(filepath.Join(t.TempDir(), "state.json"), base)
	if err != nil {
		t.Fatal(err)
	}
	content := activity(fields{"source": "integrity", "service": "demo", "action": "stored_xss", "object": "main.public.posts.body"})
	msg := message("sensor", "content-1", noon, content)
	if _, j, err := assess(base, msg, noon); err != nil || j != judgedSkipped {
		t.Fatalf("꺼진 검사 %s %v", j, err)
	}
	if err := m.observe(msg, noon); err != nil {
		t.Fatal(err)
	}
	if calls != 0 || len(m.state.Last) != 0 || len(m.state.Incidents) != 0 || len(m.state.Outbox) != 0 {
		t.Fatal("비활성 상태에서 접근하거나 기록했습니다")
	}
	base.Services[0].StoredXSSEnabled = true
	if err := m.observe(msg, noon); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m.state)
	if err != nil || calls != 1 || len(m.state.Outbox) != 1 || strings.Contains(string(raw), "sample-only") || !strings.Contains(string(raw), "active_content") {
		t.Fatal("합성 본문 판정 또는 보고 최소화 실패")
	}
}

func TestStrictEnvelope(t *testing.T) {
	for _, object := range []string{".config", "__init__.py", "node_modules/lib.js", "한글 폴더/실행 파일"} {
		if !validObject("file_check", object) {
			t.Fatal("배포 경로 누락")
		}
	}
	for _, input := range []string{`{"action":"exec","action":"heartbeat"}`, `{"Action":"exec"}`, `{"detail":null}`} {
		if decodeStrict([]byte(input), &observation{}) == nil {
			t.Fatal("모호한 관측 허용")
		}
	}
}

func TestRestartBeforeFirstObservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	for i := 0; i < 4; i++ {
		m := newMonitor(t, path)
		m.mustTick(t, noon.Add(time.Duration(2*i)*time.Minute))
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			expect(t, "첫 관측 전 반복 재시작", m.drain(t), "gap open", "gap open", "gap open")
		}
	}
}

const testBaseline = `
services:
  - name: web-demo
    publishers: {runtime: sensor-runtime, kubernetes: sensor-kubernetes}
    silence: 5m
    versions:
      1.0.0: {exec: [doc-converter], connect: ["db.demo:5432"]}
      1.1.0: {}
  - name: pushman
    publishers: {runtime: sensor-tomun}
    silence: 5m
    versions:
      0.1.0: {exec: [git]}
approvals:
  - {service: web-demo, version: 1.1.0, target: web-demo, action: deploy, object: web-demo, actor: deployer,
     from: 2026-01-02T03:00:00Z, until: 2026-01-02T04:00:00Z}
  - {service: web-demo, version: 1.1.0, target: web-demo-1, action: write, object: /etc/web/demo.conf, actor: deployer,
     from: 2026-01-02T03:00:00Z, until: 2026-01-02T04:00:00Z}
`

var noon = time.Date(2026, 1, 2, 3, 30, 0, 0, time.UTC)

type fields = map[string]any

// activity는 기준에 있는 정상 실행이다. change로 한 값씩 어긋나게 한다. nil이면 항목을 뺀다.
func activity(change fields) fields {
	f := fields{
		"synthetic": true, "source": "runtime", "service": "web-demo", "action": "exec", "version": "1.0.0",
		"target": "web-demo-1", "object": "doc-converter", "actor": "web", "evidence": "falco-1",
	}
	for k, v := range change {
		if f[k] = v; v == nil {
			delete(f, k)
		}
	}
	return f
}

func deployment(change fields) fields {
	f := activity(fields{"source": "kubernetes", "action": "deploy", "version": "1.1.0", "target": "web-demo",
		"object": "web-demo", "actor": "deployer", "evidence": "audit-1"})
	maps.Copy(f, change)
	return f
}

func heartbeat(service, source string) fields {
	return fields{"synthetic": true, "source": source, "service": service, "action": "heartbeat"}
}

func message(publisher, id string, at time.Time, payload fields) tongmun.Message {
	data, _ := json.Marshal(payload)
	return tongmun.Message{Publisher: publisher, ID: id, Topic: topicObserved, OccurredAt: at, Payload: data}
}

func mustBaseline(t *testing.T) *baseline {
	t.Helper()
	b, err := parseBaseline([]byte(testBaseline))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAssess(t *testing.T) {
	const runtime, kube = "sensor-runtime", "sensor-kubernetes"
	b := mustBaseline(t)
	for _, tt := range []struct {
		name, publisher string
		at              time.Time
		payload         fields
		want            judgment
	}{
		{"생존 신호", runtime, noon, heartbeat("web-demo", "runtime"), judgedAlive},
		{"기준에 있는 실행", runtime, noon, activity(nil), judgedExplained},
		{"기준에 있는 통신", runtime, noon, activity(fields{"action": "connect", "object": "db.demo:5432"}), judgedExplained},
		{"쿠버토문의 기준에 있는 실행", "sensor-tomun", noon, activity(fields{"service": "pushman", "version": "0.1.0", "object": "git"}), judgedExplained},
		{"쿠버토문의 설명되지 않는 실행", "sensor-tomun", noon, activity(fields{"service": "pushman", "version": "0.1.0", "object": "sh"}), judgedUnexplained},
		{"설명되지 않는 실행", runtime, noon, activity(fields{"object": "sh"}), judgedUnexplained},
		{"설명되지 않는 통신", runtime, noon, activity(fields{"action": "connect", "object": "203.0.113.9:443"}), judgedUnexplained},
		{"행동이 다르면 기준이 아님", runtime, noon, activity(fields{"action": "connect"}), judgedUnexplained},
		{"다른 버전의 기준", runtime, noon, activity(fields{"version": "1.1.0"}), judgedUnexplained},
		{"기준 없는 버전", runtime, noon, activity(fields{"version": "9.9.9"}), judgedUnversioned},

		{"승인한 배포", kube, noon, deployment(nil), judgedExplained},
		{"승인한 파일 변경", runtime, noon, activity(fields{"version": "1.1.0", "action": "write", "object": "/etc/web/demo.conf", "actor": "deployer"}), judgedExplained},
		{"승인과 버전 다름", kube, noon, deployment(fields{"version": "1.0.0"}), judgedUnexplained},
		{"승인과 파드 다름", kube, noon, deployment(fields{"target": "web-other"}), judgedUnexplained},
		{"승인과 대상 다름", kube, noon, deployment(fields{"object": "web-other"}), judgedUnexplained},
		{"승인과 행동 다름", runtime, noon, activity(fields{"version": "1.1.0", "action": "exec", "object": "/etc/web/demo.conf", "actor": "deployer"}), judgedUnexplained},
		{"승인과 주체 다름", kube, noon, deployment(fields{"actor": "web"}), judgedUnexplained},
		{"승인 전", kube, noon.Add(-31 * time.Minute), deployment(nil), judgedUnexplained},
		{"승인이 끝나는 순간", kube, noon.Add(30 * time.Minute), deployment(nil), judgedUnexplained},

		{"등록 안 된 발행자", "stranger", noon, activity(nil), judgedUntrusted},
		{"다른 출처의 발행자", kube, noon, activity(nil), judgedUntrusted},
		{"다른 서비스의 발행자", "sensor-tomun", noon, activity(nil), judgedUntrusted},
		{"빈 발행자", "", noon, activity(nil), judgedUntrusted},
		{"모르는 서비스", runtime, noon, activity(fields{"service": "unlisted"}), judgedUntrusted},
		{"등록 안 된 발행자의 깨진 관측", "stranger", noon, fields{}, judgedUntrusted},

		{"승인을 스스로 주장", runtime, noon, activity(fields{"object": "sh", "approved": true}), judgedMalformed},
		{"합성 표시 없음", runtime, noon, activity(fields{"synthetic": nil}), judgedMalformed},
		{"합성이 아님", runtime, noon, activity(fields{"synthetic": false}), judgedMalformed},
		{"명령줄 원문", runtime, noon, activity(fields{"object": "sh -c id"}), judgedMalformed},
		{"환경변수 대입", runtime, noon, activity(fields{"object": "KEY=value"}), judgedMalformed},
		{"근거 번호 없음", runtime, noon, activity(fields{"evidence": nil}), judgedMalformed},
		{"출처에 없는 행동", runtime, noon, activity(fields{"action": "deploy"}), judgedMalformed},
		{"모르는 출처", runtime, noon, activity(fields{"source": "other"}), judgedMalformed},
		{"활동을 실은 생존 신호", runtime, noon, activity(fields{"action": "heartbeat"}), judgedMalformed},
		{"미래의 관측", runtime, noon.Add(2 * time.Hour), activity(nil), judgedMalformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, got, err := assess(b, message(tt.publisher, "m-1", tt.at, tt.payload), noon.Add(time.Hour))
			if err != nil || got != tt.want {
				t.Fatalf("판정 = %q, %v, 기대 = %q", got, err, tt.want)
			}
		})
	}
}

// 적지 않은 사실은 정상의 근거가 되지 않는다.
func TestMissingFactsAreNotNormal(t *testing.T) {
	facts := func(change fields) fields {
		f := fields{"publisher": true, "valid": true, "active": true, "known": true, "planned": true, "approved": false}
		for k, v := range change {
			if f[k] = v; v == nil {
				delete(f, k)
			}
		}
		return f
	}
	for _, tt := range []struct {
		name  string
		check verdict
		group string
		facts fields
		want  bool
	}{
		{"설명됨", policy.CheckingUnexplained, "observation", facts(nil), false},
		{"기준 일치를 모름", policy.CheckingUnexplained, "observation", facts(fields{"planned": nil}), true},
		{"활동인지 모름", policy.CheckingUnexplained, "observation", facts(fields{"active": nil, "planned": false}), true},
		{"발행자를 모름", policy.CheckingUntrusted, "observation", facts(fields{"publisher": nil}), true},
		{"계약을 모름", policy.CheckingObserved, "observation", facts(fields{"valid": nil}), false},
		{"승인 시간을 모름", policy.CheckingApproved, "approval", fields{"target": true, "action": true, "actor": true}, false},
		{"수신을 모름", policy.CheckingGap, "coverage", fields{"open": false}, true},
		{"수신을 모르면 복구 아님", policy.CheckingRecovered, "coverage", fields{"open": true}, false},
	} {
		if got, err := holds(tt.check, tt.group, tt.facts); err != nil || got != tt.want {
			t.Errorf("%s: 성립 = %v, %v, 기대 = %v", tt.name, got, err, tt.want)
		}
	}
}

func newMonitor(t *testing.T, path string) *monitor {
	t.Helper()
	m, err := openMonitor(path, mustBaseline(t))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *monitor) mustTick(t *testing.T, at time.Time) {
	t.Helper()
	if err := m.tick(at); err != nil {
		t.Fatal(err)
	}
}

func (m *monitor) mustObserve(t *testing.T, msg tongmun.Message, now time.Time) {
	t.Helper()
	if err := m.observe(msg, now); err != nil {
		t.Fatal(err)
	}
}

// drain은 밀린 보고를 꺼낸다.
func (m *monitor) drain(t *testing.T) []report {
	t.Helper()
	var got []report
	for _, o := range m.state.Outbox {
		var r report
		if err := json.Unmarshal(o.Payload, &r); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	for len(m.state.Outbox) > 0 {
		m.sent()
	}
	return got
}

func statuses(reports []report) string {
	var out []string
	for _, r := range reports {
		out = append(out, r.Kind+" "+r.Status)
	}
	return strings.Join(out, ", ")
}

func expect(t *testing.T, step string, got []report, want ...string) {
	t.Helper()
	if s := statuses(got); s != strings.Join(want, ", ") {
		t.Fatalf("%s: 보고 = [%s], 기대 = %v", step, s, want)
	}
}

func TestDuplicatesJoinOneIncident(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	m := newMonitor(t, path)
	shell := func(evidence string) fields { return activity(fields{"object": "sh", "evidence": evidence}) }

	m.mustObserve(t, message("sensor-runtime", "m-1", noon, shell("falco-1")), noon)
	first := m.drain(t)
	expect(t, "첫 관측", first, "unexplained open")
	if r := first[0]; !r.Synthetic || r.Service != "web-demo" || r.Version != "1.0.0" || r.Target != "web-demo-1" || r.Evidence != "falco-1" {
		t.Errorf("보고 = %+v", r)
	}

	m.mustObserve(t, message("sensor-runtime", "m-1", noon, shell("falco-1")), noon)
	expect(t, "같은 메시지", m.drain(t))
	m.mustObserve(t, message("sensor-runtime", "m-2", noon, shell("falco-1")), noon)
	expect(t, "같은 기록을 새 ID로", m.drain(t))
	m.dirty = true
	if err := m.save(); err != nil {
		t.Fatal(err)
	}

	m = newMonitor(t, path)
	m.mustObserve(t, message("sensor-runtime", "m-1", noon, shell("falco-1")), noon)
	expect(t, "다시 시작한 뒤의 재전달", m.drain(t))
	m.mustObserve(t, message("sensor-runtime", "m-3", noon.Add(time.Minute), shell("falco-2")), noon.Add(time.Minute))
	again := m.drain(t)
	expect(t, "같은 사건의 새 근거", again, "unexplained repeated")
	if again[0].Incident != first[0].Incident || again[0].Evidence != "falco-2" {
		t.Errorf("이어진 보고 = %+v", again[0])
	}
	m.mustObserve(t, message("sensor-runtime", "m-4", noon.Add(time.Minute), activity(fields{"object": "curl"})), noon.Add(time.Minute))
	other := m.drain(t)
	expect(t, "다른 사건", other, "unexplained open")
	if other[0].Incident == first[0].Incident {
		t.Error("다른 실행을 같은 사건으로 이음")
	}

	m.forget(noon.Add(retention + 2*time.Minute))
	if len(m.state.Incidents) != 0 {
		t.Errorf("보관 기간이 지난 사건 %d개가 남음", len(m.state.Incidents))
	}
}

// 믿을 수 없는 메시지의 내용과 관측의 대상 이름은 보고와 상태 파일에 남지 않는다.
func TestReportsAreMinimal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	m := newMonitor(t, path)
	m.mustObserve(t, message("stranger", "private id", noon, activity(fields{"actor": "canary-actor"})), noon)
	m.mustObserve(t, message("sensor-runtime", "m-2", noon, activity(fields{"object": "canary command --flag"})), noon)
	m.mustObserve(t, message("sensor-runtime", "m-3", noon, activity(fields{"object": "canary-object"})), noon)
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "canary") || strings.Contains(string(data), "private id") {
		t.Fatalf("상태에 원문이 남음: %v", err)
	}
	expect(t, "세 보고", m.drain(t), "untrusted open", "malformed open", "unexplained open")
}

func only(reports []report, source string) []report {
	return slices.DeleteFunc(reports, func(r report) bool { return r.Service != "web-demo" || r.Source != source })
}

func TestSilenceOpensAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	m := newMonitor(t, path)
	beat := func(id string, at, now time.Time) {
		m.mustObserve(t, message("sensor-runtime", id, at, heartbeat("web-demo", "runtime")), now)
	}
	m.mustTick(t, noon)
	beat("h-1", noon, noon)
	m.mustTick(t, noon.Add(5*time.Minute))
	expect(t, "허용 시간 안", m.drain(t))

	late := noon.Add(5*time.Minute + time.Second)
	m.mustTick(t, late)
	got := m.drain(t)
	// 다른 출처와 다른 서비스도 따로 잰다. 한 번도 관측하지 못한 칸도 찾는다.
	expect(t, "무수신", got, "gap open", "gap open", "gap open")
	gap := only(got, "runtime")[0]
	if !gap.Since.Equal(noon) {
		t.Errorf("공백의 시작 = %v", gap.Since)
	}
	m.mustTick(t, late.Add(time.Hour))
	expect(t, "이미 알린 공백", m.drain(t))

	// 믿을 수 없는 메시지, 다른 출처, 밀린 옛 관측은 공백을 닫지 않는다.
	now := noon.Add(2 * time.Hour)
	m.mustObserve(t, message("stranger", "x-1", now, heartbeat("web-demo", "runtime")), now)
	expect(t, "위조한 생존 신호", m.drain(t), "untrusted open")
	m.mustObserve(t, message("sensor-kubernetes", "k-1", now, heartbeat("web-demo", "kubernetes")), now)
	expect(t, "다른 출처", only(m.drain(t), "runtime"))
	beat("h-2", noon.Add(time.Hour), now)
	expect(t, "밀린 옛 관측", m.drain(t))

	// 다시 시작한 것만으로 닫히지 않는다.
	m.dirty = true
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	m = newMonitor(t, path)
	m.mustTick(t, now)
	expect(t, "재시작", m.drain(t))

	beat("h-3", now, now)
	got = m.drain(t)
	expect(t, "복구", got, "gap recovered")
	if r := got[0]; r.Incident != gap.Incident || !r.Since.Equal(noon) || !r.Until.Equal(now) {
		t.Errorf("복구 보고 = %+v", r)
	}
}

// AuditMan이 꺼져 있던 동안의 공백은 재시작 직후에 열고 새 관측으로만 닫는다.
func TestOutageAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	m := newMonitor(t, path)
	m.mustObserve(t, message("sensor-runtime", "h-1", noon, heartbeat("web-demo", "runtime")), noon)
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	now := noon.Add(time.Hour)
	m = newMonitor(t, path)
	m.mustTick(t, now)
	expect(t, "재시작 직후 마지막 수신 시각 확인", m.drain(t), "gap open")
	m.mustObserve(t, message("sensor-runtime", "h-2", now, heartbeat("web-demo", "runtime")), now)
	expect(t, "새 관측으로 복구", m.drain(t), "gap recovered")
}

func TestBrokenFilesAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, ""} {
		if _, err := openMonitor(p, mustBaseline(t)); err == nil {
			t.Errorf("상태 파일 %q를 받음", p)
		}
	}
	for name, change := range map[string][2]string{
		"모르는 항목":     {"silence: 5m", "silence: 5m\n    enforce: true"},
		"모르는 출처":     {"runtime: sensor-runtime", "other: sensor-runtime"},
		"단위 없는 시간":   {"silence: 5m", "silence: 300"},
		"기준에 넣은 배포":  {"exec: [git]", "deploy: [git]"},
		"같은 서비스 두 번": {"name: pushman", "name: web-demo"},
		"모르는 서비스 승인": {"{service: web-demo, version: 1.1.0, target: web-demo,", "{service: other, version: 1.1.0, target: web-demo,"},
		"끝이 없는 승인":   {", until: 2026-01-02T04:00:00Z", ""},
	} {
		text := strings.Replace(testBaseline, change[0], change[1], 1)
		if text == testBaseline {
			t.Fatalf("%s: 바꿀 글자가 없음", name)
		}
		if _, err := parseBaseline([]byte(text)); err == nil {
			t.Errorf("%s: 기준을 받음", name)
		}
	}
}

func TestObserveCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.yaml")
	if err := os.WriteFile(path, []byte(testBaseline), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUDITMAN_BASELINE", path)
	payload, _ := json.Marshal(activity(fields{"object": "sh"}))
	input := `{"publisher":"sensor-runtime","id":"m-1","occurred_at":"2026-01-02T03:30:00Z","payload":` + string(payload) + `}`
	for text, want := range map[string]any{input: "unexplained", input + "{}": nil, `{}`: nil, `{"extra":1}`: nil} {
		c := tm.NewContext()
		err := Observe(c, tm.Backing{tm.InSpec{Name: "input", Value: text}, tm.OutSpec{Name: "judgment", Path: []string{"judgment"}}})
		got, _ := c.Get("judgment")
		if got != want || (err == nil) != (want != nil) {
			t.Errorf("판정 = %v, %v, 기대 = %v", got, err, want)
		}
	}
}
