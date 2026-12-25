package auditman

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/tongmun/tongmun/go/pkg/tongmun"

	"auditman/internal/tangdown/cli/services/policy"
)

// retention은 같은 사건으로 잇고 재전달을 알아보는 기간이다. 감사맨의 합성 시험에서는 7일간 근거를 유지한다.
const retention = 7 * 24 * time.Hour

// state는 다시 시작해도 이어 가는 기록이다. 관측의 원문은 두지 않는다.
type state struct {
	LogPolicy int64                 `json:"log_policy,omitempty"`
	Logs      map[string]logSummary `json:"logs,omitempty"`
	Live      bool                  `json:"live"`
	Watermark time.Time             `json:"watermark"`
	Episodes  map[string]string     `json:"episodes,omitempty"` // 대조 대상별로 아직 복구를 확인하지 못한 사건
	Cases     map[string]*handoff   `json:"cases,omitempty"`    // 사건별 지정 보고, 접수와 운영자 인수·해결은 별도다.
	Started   map[string]time.Time  `json:"started"`            // 첫 관측 이전에도 재시작을 넘어 무수신 시간을 잰다.
	Last      map[string]time.Time  `json:"last"`               // 감시 칸 → 마지막 관측 시각
	Gaps      map[string]time.Time  `json:"gaps"`               // 감시 칸 → 열린 공백의 시작
	Incidents map[string]*incident  `json:"incidents"`          // 사건의 열쇠(해시) → 사건
	Outbox    []outbound            `json:"outbox"`             // MsgMan이 아직 접수하지 않은 보고
}

// incident는 이어지는 사건 하나다. Seen은 이미 보고한 근거의 해시와 받은 시각이다.
type incident struct {
	ID   string               `json:"id"`
	Seen map[string]time.Time `json:"seen"`
}

// outbound는 보고 한 건이다. ID가 내용의 해시라서 다시 보내도 MsgMan의 "발행 내용 충돌"이 나지 않는다.
type outbound struct {
	Case       string          `json:"case,omitempty"`
	Operator   string          `json:"operator,omitempty"`
	ID         string          `json:"id"`
	Subject    string          `json:"subject"`
	OccurredAt time.Time       `json:"occurred_at"`
	Payload    json.RawMessage `json:"payload"`
}

// handoff는 최근 보고를 인수해야 할 운영자를 고정한다. 새 근거는 다시 인수받는다.
type handoff struct {
	HandedAt   time.Time `json:"handed_at"`
	AcceptedAt time.Time `json:"accepted_at"`
	TakenAt    time.Time `json:"taken_at"`
	Reason     string    `json:"reason"`
	Status     string    `json:"status"`
	Operator   string    `json:"operator"`
	Report     string    `json:"report"`
	Opened     time.Time `json:"opened"`
	Accepted   bool      `json:"accepted"`
	Taken      bool      `json:"taken"`
	Resolved   bool      `json:"resolved"`
}

// report는 audit.incident의 payload다. 바뀐 대상의 이름은 싣지 않는다. 근거 번호로 센서에서 찾는다.
type report struct {
	Reason    string     `json:"reason,omitempty"`
	Synthetic bool       `json:"synthetic"`
	Incident  string     `json:"incident"` // 이어지는 보고는 번호가 같다
	Kind      string     `json:"kind"`     // unexplained, unversioned, untrusted, malformed, gap
	Status    string     `json:"status"`   // open, repeated, recovered
	Publisher string     `json:"publisher,omitempty"`
	Message   string     `json:"message,omitempty"` // 관측 메시지의 ID
	Service   string     `json:"service,omitempty"`
	Source    string     `json:"source,omitempty"`
	Version   string     `json:"version,omitempty"`
	Target    string     `json:"target,omitempty"`
	Action    string     `json:"action,omitempty"`
	Actor     string     `json:"actor,omitempty"`
	Evidence  string     `json:"evidence,omitempty"`
	Since     *time.Time `json:"since,omitempty"` // 공백의 시작
	Until     *time.Time `json:"until,omitempty"` // 관측이 다시 들어온 시각
}

var errState = errors.New("AUDITMAN_STATE의 상태 파일을 읽거나 쓰지 못했습니다")

// monitor는 관측과 시간의 흐름을 사건으로 바꾼다. 고루틴 하나에서만 쓴다.
type monitor struct {
	logs          <-chan logSample
	lastActivity  map[string]time.Time
	confirmed     time.Time
	needEmergency bool
	witness       *witness
	operator      string
	path          string
	base          *baseline
	state         state
	dirty         bool
}

func openMonitor(path string, b *baseline) (*monitor, error) {
	if cfg := b.Audit; cfg != nil {
		absolute, err := filepath.Abs(path)
		if err != nil || covers(cfg.EvidenceDir, absolute) || covers(cfg.EmergencyDir, absolute) {
			return nil, errState
		}
	}
	m := &monitor{path: path, base: b, dirty: true, lastActivity: map[string]time.Time{}}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &m.state)
		if m.state.Live != b.live() {
			return nil, errState
		}
	} else if errors.Is(err, fs.ErrNotExist) && path != "" {
		err = nil
		m.state.Live = b.live()
	}
	// 깨진 상태를 빈 상태로 바꾸면 열린 공백과 밀린 보고를 말없이 잃는다.
	if err != nil {
		return nil, errState
	}
	if m.state.Started == nil {
		m.state.Started = map[string]time.Time{}
	}
	if m.state.Cases == nil {
		m.state.Cases = map[string]*handoff{}
	}
	if m.state.Episodes == nil {
		m.state.Episodes = map[string]string{}
	}
	if m.state.Last == nil {
		m.state.Last = map[string]time.Time{}
	}
	if m.state.Gaps == nil {
		m.state.Gaps = map[string]time.Time{}
	}
	if m.state.Incidents == nil {
		m.state.Incidents = map[string]*incident{}
	}
	if cfg := b.Audit; cfg != nil {
		m.operator = cfg.Operator
		m.witness = &witness{operator: cfg.Operator, emergencyDir: cfg.EmergencyDir, grace: cfg.Grace, read: cfg.read}
	}
	// 발행 당시 경로와 지정 수신자를 보존한다. 미접수 전역 보고를 조용히 재발행하지 않는다.
	for _, o := range m.state.Outbox {
		if m.operator != "" && (o.Case == "" || o.Operator != m.operator) {
			return nil, errState
		}
	}
	for _, h := range m.state.Cases {
		if h == nil || m.operator != "" && !h.Resolved && h.Operator != m.operator {
			return nil, errState
		}
	}
	return m, m.save()
}

// save는 바뀐 상태를 디스크까지 쓴다. 쓰다 끊겨도 앞의 파일이 남는다.
func (m *monitor) save() error {
	if m.dirty {
		m.needEmergency = true
	}
	err := m.checkpoint()
	if m.witness != nil && m.needEmergency {
		if m.emergency(m.witness.emergencyDir) != nil {
			log.Print("감사맨 긴급 인계 실패. 독립 저장소를 확인하십시오.")
		} else {
			m.needEmergency = false
		}
	}
	if err == nil && m.dirty {
		return m.checkpoint()
	}
	return err
}

func (m *monitor) checkpoint() error {
	if !m.dirty {
		return nil
	}
	data, err := json.Marshal(m.state)
	if err != nil {
		return errState
	}
	if err := writeSnapshot(m.path, data); err != nil {
		return err
	}
	m.dirty = false
	return nil
}

func writeSnapshot(path string, data []byte) error {
	next := path + ".next"
	f, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return errState
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil || os.Rename(next, path) != nil {
		return errState
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errState
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return errState
	}
	return nil
}

func cell(service, source string) string { return service + " " + source }

// tick은 무수신 시간을 넘긴 감시 칸을 찾는다. 메시지가 하나도 오지 않아도 부른다.
func (m *monitor) tick(now time.Time) error {
	if err := m.inspectWitness(now); err != nil {
		return err
	}
	if err := m.drainLogs(now); err != nil {
		return err
	}
	m.forget(now)
	for _, s := range m.base.Services {
		for _, source := range slices.Sorted(maps.Keys(s.Publishers)) {
			key := cell(s.Name, source)
			if _, open := m.state.Gaps[key]; open {
				continue // 복구는 새 관측만 근거로 삼는다. 다시 시작한 것은 복구가 아니다.
			}
			since, known := m.state.Last[key]
			if !known {
				since = m.state.Started[key]
			}
			if since.IsZero() {
				since = now
				m.state.Started[key] = now
				m.dirty = true
			}
			if err := m.cover(s.Name, source, now.Sub(since) > s.Silence, since, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// cover는 감시 칸 하나의 공백이 열리거나 닫히는지 정책에 묻고 보고를 만든다.
func (m *monitor) cover(service, source string, silent bool, since, seen time.Time) error {
	key := cell(service, source)
	opened, open := m.state.Gaps[key]
	facts := map[string]any{"silent": silent, "open": open}
	gap, err := holds(policy.CheckingGap, "coverage", facts)
	if err != nil {
		return err
	}
	recovered, err := holds(policy.CheckingRecovered, "coverage", facts)
	if err != nil {
		return err
	}
	r := report{Kind: "gap", Service: service, Source: source}
	if gap {
		m.state.Gaps[key] = since
		r.Status, r.Since = "open", utc(since)
		r.Incident = digest("gap", key, stamp(since))
		return m.send(r, service, since)
	}
	if recovered {
		delete(m.state.Gaps, key)
		r.Status, r.Since, r.Until = "recovered", utc(opened), utc(seen)
		r.Incident = digest("gap", key, stamp(opened))
		return m.send(r, service, seen)
	}
	return nil
}

// observe는 관측 메시지 한 건을 판정하고 필요한 보고를 만든다.
func (m *monitor) observe(msg tongmun.Message, now time.Time) error {
	o, judged, err := assess(m.base, msg, now)
	if errors.Is(err, errPolicy) {
		r := report{Kind: string(judgedUnversioned), Reason: "policy_failed", Publisher: safe(msg.Publisher), Message: safe(msg.ID)}
		return m.incident(r, "auditman", digest(r.Reason, msg.Publisher), digest(msg.Publisher, msg.ID), msg.OccurredAt, now)
	}
	if err != nil {
		return err
	}
	at := msg.OccurredAt
	switch judged {
	case judgedSkipped:
		return nil
	case judgedUntrusted, judgedMalformed:
		// 믿을 수 없는 내용은 옮기지 않는다. 발행자마다 한 사건으로 잇는다.
		r := report{Kind: string(judged), Publisher: safe(msg.Publisher), Message: safe(msg.ID)}
		return m.incident(r, "auditman", digest(r.Kind, msg.Publisher), digest(msg.Publisher, msg.ID), at, now)
	}
	if err := m.alive(o, at, now); err != nil {
		return err
	}
	if m.base.live() && judged == judgedExplained && !at.After(now) && at.After(m.lastActivity[o.Service]) {
		m.lastActivity[o.Service] = at
	}
	if judged != judgedUnexplained && judged != judgedUnversioned {
		return nil
	}
	r := report{
		Kind: string(judged), Publisher: safe(msg.Publisher), Message: safe(msg.ID), Service: o.Service, Source: o.Source,
		Version: o.Version, Target: o.Target, Action: o.Action, Actor: o.Actor, Evidence: o.Evidence, Reason: o.reason,
	}
	key := digest(o.Source, o.Service, o.Version, o.Target, o.Action, o.Object, o.Actor)
	// 수집기가 같은 기록을 새 메시지 ID로 다시 보내도 근거가 같다.
	return m.incident(r, o.Service, key, digest(key, o.Evidence, stamp(at)), at, now)
}

// alive는 감시가 이어진 시각을 적는다. 받은 시각이 아니라 관측한 시각으로 잰다.
// 밀린 옛 관측이 한꺼번에 와도 지금 보고 있다는 근거가 되지 않는다.
func (m *monitor) alive(o observation, at, now time.Time) error {
	key, silence := cell(o.Service, o.Source), m.base.service(o.Service).Silence
	last, known := m.state.Last[key]
	if known && at.Sub(last) > silence {
		// 시계보다 메시지가 먼저 와도 건너뛴 구간을 보고한다.
		if err := m.cover(o.Service, o.Source, true, last, at); err != nil {
			return err
		}
	}
	if !known || at.After(last) {
		last = at
		m.state.Last[key] = at
		m.dirty = true
	}
	if _, open := m.state.Gaps[key]; !open {
		return nil // 새 공백은 tick이 연다.
	}
	return m.cover(o.Service, o.Source, now.Sub(last) > silence, last, last)
}

// incident는 근거를 사건에 잇는다. 이미 보고한 근거면 아무것도 하지 않는다.
func (m *monitor) incident(r report, subject, key, evidence string, at, now time.Time) error {
	found, ok := m.state.Incidents[key]
	r.Status = "repeated"
	if !ok {
		found = &incident{ID: digest(key, evidence), Seen: map[string]time.Time{}}
		m.state.Incidents[key] = found
		r.Status = "open"
	}
	if _, dup := found.Seen[evidence]; dup {
		return nil
	}
	found.Seen[evidence] = now
	r.Incident = found.ID
	return m.send(r, subject, at)
}

// forget은 보관 기간이 지난 근거를 지운다. 근거가 남지 않은 사건의 다음 근거는 새 사건이 된다.
func (m *monitor) forget(now time.Time) {
	for key, i := range m.state.Incidents {
		for evidence, at := range i.Seen {
			if now.Sub(at) > retention {
				delete(i.Seen, evidence)
				m.dirty = true
			}
		}
		if len(i.Seen) == 0 {
			delete(m.state.Incidents, key)
		}
	}
}

func (m *monitor) send(r report, subject string, at time.Time) error {
	r.Synthetic = !m.base.live()
	if m.base.live() {
		// 실관측에서는 원래 식별자와 주체를 사건 보고에 복제하지 않는다.
		r.Publisher, r.Message, r.Actor, r.Target = "", "", "", ""
		if r.Evidence != "" {
			r.Evidence = digest(r.Service, r.Action, r.Evidence)
		}
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return errState
	}
	o := outbound{
		ID: "auditman-" + digest(subject, stamp(at), string(payload)), Subject: subject, OccurredAt: at.UTC(), Payload: payload,
	}
	if m.operator != "" {
		o.Operator, o.Case = m.operator, r.Incident
		prev := m.state.Cases[o.Case]
		if prev != nil && prev.Report == o.ID {
			return nil
		}
		reason := r.Reason
		if reason == "" {
			reason = r.Kind
		}
		m.state.Cases[o.Case] = &handoff{Operator: o.Operator, Report: o.ID, Opened: o.OccurredAt, Reason: reason, Status: r.Status}
	}
	m.state.Outbox = append(m.state.Outbox, o)
	m.dirty = true
	return nil
}

// sent는 MsgMan이 접수한 맨 앞의 보고를 뺀다.
func (m *monitor) sent() {
	o := m.state.Outbox[0]
	if h := m.state.Cases[o.Case]; h != nil && h.Report == o.ID {
		h.Accepted = true
		h.AcceptedAt = time.Now().UTC()
	}
	m.state.Outbox = slices.Delete(m.state.Outbox, 0, 1)
	m.dirty = true
}

func utc(t time.Time) *time.Time { t = t.UTC(); return &t }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// safe는 식별자 꼴이 아닌 값을 해시로 바꾼다.
func safe(s string) string {
	if identifier(s) {
		return s
	}
	return "sha256:" + digest(s)
}

// digest는 경계가 섞이지 않게 JSON 배열로 묶어 해시한다.
func digest(parts ...string) string {
	data, _ := json.Marshal(parts)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}
