package auditman

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

type auditConfig struct {
	Live         bool          `yaml:"live"`
	Operator     string        `yaml:"operator"`
	EvidenceDir  string        `yaml:"evidence_dir"`
	Grace        time.Duration `yaml:"grace"`
	EmergencyDir string        `yaml:"emergency_dir"`
}

func (b *baseline) live() bool { return b.Audit != nil && b.Audit.Live }

func (c auditConfig) valid() bool {
	if !identifier(c.Operator) || c.Grace < time.Second {
		return false
	}
	for _, dir := range []string{c.EvidenceDir, c.EmergencyDir} {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
			return false
		}
		if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
			return false
		}
	}
	return !covers(c.EvidenceDir, c.EmergencyDir) && !covers(c.EmergencyDir, c.EvidenceDir)
}

// 역할별 증거 파일은 MsgMan에 쓰기 권한이 없는 별도 저장소에서 읽는다.
// 모든 필드가 명시된 요약만 허용한다. 오류에 파일 내용이나 경로를 담지 않는다.
type evidenceFile[T any] struct {
	Synthetic bool   `json:"synthetic"`
	At        string `json:"at"`
	Rows      []T    `json:"rows"`
}

type acceptance struct {
	Key      string `json:"key"`
	Accepted string `json:"accepted_at"`
}
type audience struct {
	Key      string   `json:"key"`
	Expected []string `json:"expected"`
	Revoked  []string `json:"revoked"`
	Required bool     `json:"required"`
}
type receipt struct {
	Key      string   `json:"key"`
	Received []string `json:"received"`
	Gaps     []string `json:"gaps"`
}
type probe struct {
	Down bool `json:"down"`
}
type liveProbe struct {
	Down       bool `json:"down"`
	Front      bool `json:"front_home_200"`
	Decision   bool `json:"decision_connected"`
	Catalog    bool `json:"trman_catalog_200"`
	ManagePage bool `json:"roleman_manage_page_200"`
	ReadState  bool `json:"roleman_read_state_200"`
	Gate       bool `json:"gateman_enforcing"`
	Admin      bool `json:"admin_authenticated"`
}
type confirmation struct {
	Incident string `json:"incident"`
	Report   string `json:"report"`
	Operator string `json:"operator"`
	Step     string `json:"step"`
	At       string `json:"at"`
}

var opaqueID = regexp.MustCompile("^[a-f0-9]{32}$")

func readEvidence[T any](cfg auditConfig, name string, doc *evidenceFile[T]) (time.Time, error) {
	const limit = 1 << 20
	if cfg.Live && (syscall.Access(cfg.EvidenceDir, 2) == nil || syscall.Access(filepath.Join(cfg.EvidenceDir, name), 2) == nil) {
		return time.Time{}, errInput
	}
	f, err := os.OpenFile(filepath.Join(cfg.EvidenceDir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return time.Time{}, errInput
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || cfg.Live && info.Mode().Perm()&0002 != 0 {
		return time.Time{}, errInput
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || !utf8.Valid(data) || !decodeExact(data, doc) || doc.Synthetic == cfg.Live || doc.Rows == nil {
		return time.Time{}, errInput
	}
	at, err := time.Parse(time.RFC3339Nano, doc.At)
	if err != nil || at.IsZero() || at.After(time.Now()) {
		return time.Time{}, errInput
	}
	return at, nil
}

func uniqueIDs(keys []string) (map[string]bool, bool) {
	if keys == nil {
		return nil, false
	}
	ids := make(map[string]bool, len(keys))
	for _, key := range keys {
		if !opaqueID.MatchString(key) || ids[key] {
			return nil, false
		}
		ids[key] = true
	}
	return ids, true
}

// 모든 원장의 동일한 기준 시각을 확인한다. 서로 다른 시점의 요약은 한 번 다시 읽고
// 여전히 일치하지 않으면 증거 공백으로 남긴다.
func (c auditConfig) read() (evidenceSnapshot, error) {
	s, err := c.snapshot()
	if err != nil {
		return c.snapshot()
	}
	return s, nil
}

func (c auditConfig) snapshot() (evidenceSnapshot, error) {
	var publishers evidenceFile[acceptance]
	var authority evidenceFile[audience]
	var receivers evidenceFile[receipt]
	var operators evidenceFile[confirmation]
	var invalid evidenceSnapshot
	at, down, proven, err := c.checkProbe()
	if err != nil {
		return invalid, errInput
	}
	if t, e := readEvidence(c, "publisher.json", &publishers); e != nil || !t.Equal(at) {
		return invalid, errInput
	}
	if t, e := readEvidence(c, "authority.json", &authority); e != nil || !t.Equal(at) {
		return invalid, errInput
	}
	if t, e := readEvidence(c, "receiver.json", &receivers); e != nil || !t.Equal(at) {
		return invalid, errInput
	}
	if t, e := readEvidence(c, "operator.json", &operators); e != nil || !t.Equal(at) {
		return invalid, errInput
	}
	s := evidenceSnapshot{at: at, down: down, proven: proven, messages: map[string]auditSummary{}}
	for _, r := range publishers.Rows {
		when, e := time.Parse(time.RFC3339Nano, r.Accepted)
		if e != nil || when.IsZero() || when.After(at) || !opaqueID.MatchString(r.Key) || !s.messages[r.Key].acceptedAt.IsZero() {
			return invalid, errInput
		}
		s.messages[r.Key] = auditSummary{acceptedAt: when}
	}
	for _, r := range authority.Rows {
		a := s.messages[r.Key]
		if !opaqueID.MatchString(r.Key) || a.expected != nil {
			return invalid, errInput
		}
		expected, ok := uniqueIDs(r.Expected)
		revoked, valid := uniqueIDs(r.Revoked)
		if !ok || !valid {
			return invalid, errInput
		}
		a.expected, a.revoked, a.required = expected, revoked, r.Required
		s.messages[r.Key] = a
	}
	for _, r := range receivers.Rows {
		a := s.messages[r.Key]
		if !opaqueID.MatchString(r.Key) || a.received != nil {
			return invalid, errInput
		}
		got, ok := uniqueIDs(r.Received)
		gaps, valid := uniqueIDs(r.Gaps)
		if !ok || !valid {
			return invalid, errInput
		}
		a.received, a.collectionGap = got, gaps
		s.messages[r.Key] = a
	}
	for key, a := range s.messages {
		if a.received == nil {
			return invalid, errInput
		}
		for id := range a.collectionGap {
			if !a.expected[id] || a.received[id] {
				return invalid, errInput
			}
		}
		if a.acceptedAt.IsZero() && len(a.received) == 0 {
			delete(s.messages, key)
		}
	}
	last := make(map[string]time.Time)
	for _, r := range operators.Rows {
		when, e := time.Parse(time.RFC3339Nano, r.At)
		id, prefixed := strings.CutPrefix(r.Report, "auditman-")
		if e != nil || when.After(at) || when.IsZero() || !prefixed || !opaqueID.MatchString(id) || !opaqueID.MatchString(r.Incident) || r.Operator != c.Operator {
			return invalid, errInput
		}
		if r.Step != "taken" && r.Step != "resolved" {
			return invalid, errInput
		}
		if !when.After(last[r.Report]) {
			return invalid, errInput
		}
		last[r.Report] = when
		s.confirmations = append(s.confirmations, operatorConfirmation{incident: r.Incident, operator: r.Operator, report: r.Report, at: when, taken: r.Step == "taken", resolved: r.Step == "resolved"})
	}
	return s, nil
}

func (c auditConfig) checkProbe() (time.Time, bool, bool, error) {
	if !c.Live {
		var doc evidenceFile[probe]
		at, err := readEvidence(c, "probe.json", &doc)
		if err != nil || len(doc.Rows) != 1 {
			return time.Time{}, false, false, errInput
		}
		return at, doc.Rows[0].Down, false, nil
	}
	var doc evidenceFile[liveProbe]
	at, err := readEvidence(c, "probe.json", &doc)
	if err != nil || len(doc.Rows) != 1 {
		return time.Time{}, false, false, errInput
	}
	p := doc.Rows[0]
	return at, p.Down, p.Front && p.Decision && p.Catalog && p.ManagePage && p.ReadState && p.Gate && p.Admin, nil
}
