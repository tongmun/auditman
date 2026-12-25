package auditman

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// 독립 관측은 MsgMan이나 공용 DB를 경유하지 않는다.
type witness struct {
	operator, emergencyDir string
	grace                  time.Duration
	read                   func() (evidenceSnapshot, error)
}

type evidenceSnapshot struct {
	proven        bool
	at            time.Time
	down          bool
	messages      map[string]auditSummary
	confirmations []operatorConfirmation
}

type operatorConfirmation struct {
	at                         time.Time
	incident, operator, report string
	taken, resolved            bool
}

func (m *monitor) inspectWitness(now time.Time) error {
	m.confirmed = time.Time{}
	if m.witness == nil {
		return nil
	}
	w := m.witness
	s, err := w.read()
	fresh := err == nil && !s.at.IsZero() && !s.at.After(now) && !s.at.Before(m.state.Watermark) && now.Sub(s.at) <= w.grace
	if err := m.reconcile(digest("independent", "collection"), "evidence_gap", fresh, now); err != nil {
		return err
	}
	if !fresh {
		return nil
	}
	if s.at.After(m.state.Watermark) {
		m.state.Watermark = s.at
		m.dirty = true
	}
	if err := m.reconcile(digest("independent", "probe"), "outage", !s.down, now); err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(s.messages)) {
		if err := m.compareSummary(key, s.messages[key], w.grace, s.down, s.at); err != nil {
			return err
		}
		a := s.messages[key]
		if s.proven && !s.down && a.acceptedAt.After(m.confirmed) && s.at.Sub(a.acceptedAt) <= w.grace && matchedDelivery(a) {
			m.confirmed = a.acceptedAt
		}
	}
	for _, c := range s.confirmations {
		h := m.state.Cases[c.incident]
		if h == nil {
			continue
		}
		ready := h.AcceptedAt
		if ready.IsZero() || !h.HandedAt.IsZero() && h.HandedAt.Before(ready) {
			ready = h.HandedAt
		}
		if ready.IsZero() || !c.at.After(ready) || c.at.After(now) || c.resolved && !c.at.After(h.TakenAt) {
			continue
		}
		before := h.Taken
		m.confirmCase(c.incident, c.operator, c.report, c.taken, c.resolved)
		if !before && h.Taken {
			h.TakenAt = c.at
		}
	}
	return nil
}

func matchedDelivery(a auditSummary) bool {
	for id := range a.expected {
		if a.received[id] && !a.revoked[id] && !a.collectionGap[id] {
			return true
		}
	}
	return false
}

// 운영자 인계는 메시지 중개기와 공용 DB를 쓰지 않는다. 파일 한 개가 한 사건의 최신 상태다.
func (m *monitor) emergency(dir string) error {
	for id, h := range m.state.Cases {
		if len(id) != 32 || h == nil || filepath.Base(id) != id {
			return errState
		}
		copy := *h
		if copy.HandedAt.IsZero() {
			copy.HandedAt = time.Now().UTC()
		}
		data, err := json.Marshal(copy)
		if err != nil {
			return errState
		}
		path := filepath.Join(dir, id+".json")
		prev, err := os.ReadFile(path)
		if err == nil && string(prev) == string(data) {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errState
		}
		if err := writeSnapshot(path, data); err != nil {
			return err
		}
		if h.HandedAt.IsZero() {
			h.HandedAt = copy.HandedAt
			m.dirty = true
		}
	}
	return nil
}

// 대조 단위는 발행자와 발행 ID를 함께 가명화한 하나의 메시지다.
type auditSummary struct {
	collectionGap map[string]bool
	deferredUntil time.Time
	acceptedAt    time.Time
	expected      map[string]bool // nil은 미상, 빈 맵은 승인된 대상 0명
	received      map[string]bool
	revoked       map[string]bool
	required      bool
}

func (m *monitor) compareSummary(message string, a auditSummary, grace time.Duration, down bool, now time.Time) error {
	peers := 0
	for target := range a.received {
		if a.expected[target] && !a.revoked[target] {
			peers++
		}
	}
	targets := maps.Clone(a.received)
	if targets == nil {
		targets = map[string]bool{}
	}
	maps.Copy(targets, a.expected)
	if len(a.expected) == 0 {
		targets[""] = true
	}
	if len(a.expected) > 0 && !a.acceptedAt.IsZero() {
		if err := m.reconcile(digest("receipt", message, ""), "assigned", true, now); err != nil {
			return err
		}
	}
	for _, target := range slices.Sorted(maps.Keys(targets)) {
		if err := m.reconcile(digest("independent", "receiver", message, target), "receipt_gap", !a.collectionGap[target], now); err != nil {
			return err
		}
		f := deliveryFacts{
			accepted: !a.acceptedAt.IsZero(), expectedKnown: a.expected != nil, expected: a.expected[target],
			received: a.received[target], revoked: a.revoked[target], observed: !a.collectionGap[target], brokerDown: down,
			expired: !now.Before(a.acceptedAt.Add(grace)) && !now.Before(a.deferredUntil), peerReceived: peers > 0, required: a.required && target == "",
		}
		if err := m.compareRecipient(message, target, f, now); err != nil {
			return err
		}
	}
	return nil
}

// reconcile는 같은 누락을 매번 알리지 않는다. 관측이 사라져도 명시적인 복구 전까지 유지한다.
func (m *monitor) reconcile(key, reason string, recovered bool, now time.Time) error {
	id, open := m.state.Episodes[key]
	if !open && recovered {
		return nil
	}
	status := "open"
	if recovered {
		// 이후 요약에서 철회나 인수 기록이 사라져도 과거의 권한 위반을 취소하지 않는다.
		if h := m.state.Cases[id]; h != nil && h.Reason == "unauthorized" {
			return nil
		}
		status = "recovered"
		delete(m.state.Episodes, key)
	} else if open {
		h := m.state.Cases[id]
		if h == nil || h.Reason == reason || h.Reason == "unauthorized" {
			return nil
		}
		status = "repeated"
	} else {
		id = digest("msgman", key, stamp(now))
		m.state.Episodes[key] = id
	}
	return m.send(report{
		Kind: "msgman", Service: "msgman", Status: status, Reason: reason,
		Incident: id, Evidence: key,
	}, "msgman", now)
}

// 수신자마다 실제 인수와 승인 상태를 독립 대조한다.
func (m *monitor) compareRecipient(message, recipient string, facts deliveryFacts, now time.Time) error {
	code, err := classifyDelivery(facts)
	if err != nil {
		return err
	}
	key := digest("receipt", message, recipient)
	switch code {
	case "received", "revoked", "unsubscribed":
		return m.reconcile(key, code, true, now)
	case "unauthorized", "unassigned", "selective_missing", "missing", "unknown":
		return m.reconcile(key, code, false, now)
	}
	return nil
}

// 접수, 운영자 인수, 해결은 각각 다른 증거다. 과거 보고나 다른 운영자의 확인은 쓰지 않는다.
func (m *monitor) confirmCase(incident, operator, reportID string, taken, resolved bool) {
	h := m.state.Cases[incident]
	if h == nil || h.Operator != operator || h.Report != reportID || h.Resolved || (!h.Accepted && h.HandedAt.IsZero()) {
		return
	}
	if taken {
		if h.Taken {
			return
		}
		h.Taken = true
		m.dirty = true
		return
	}
	if !resolved || !h.Taken {
		return
	}
	for _, open := range m.state.Episodes {
		if open == incident && h.Reason != "unauthorized" {
			return
		}
	}
	h.Resolved = true
	m.dirty = true
}
