package auditman

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"auditman/internal/tangdown/cli/services/policy"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

func (m *monitor) active(now time.Time) bool {
	if len(m.base.Services) == 0 {
		return false
	}
	for _, service := range m.base.Services {
		last := m.lastActivity[service.Name]
		if last.IsZero() || last.After(now) || now.Sub(last) > service.Silence {
			return false
		}
	}
	return true
}

func (s *server) healthy(now time.Time) bool {
	m := s.monitor
	if !m.base.live() {
		return false
	}
	c := m.base.Audit
	dir, err := os.Stat(c.EmergencyDir)
	writable := err == nil && dir.IsDir() && syscall.Access(c.EmergencyDir, 3) == nil
	ok, err := holds(policy.CheckingReady, "readiness", map[string]any{
		"registered": s.client != nil,
		"evidence":   !m.confirmed.IsZero() && !m.confirmed.After(now) && now.Sub(m.confirmed) <= c.Grace,
		"activity":   m.active(now),
		"clear":      len(m.state.Gaps) == 0 && len(m.state.Episodes) == 0,
		"stored":     writable && !m.dirty && !m.needEmergency && len(m.state.Outbox) == 0,
	})
	return err == nil && ok
}

func (s *server) stopReady() {
	s.probeOpen.Store(false)
	if s.ready != nil {
		s.ready.Close()
		s.ready = nil
	}
}

// TCP 준비 검사는 데이터를 주고받지 않는다. 접속 해제와 증거 만료 때 닫는다.
func (s *server) updateReady(address string) error {
	if !s.healthy(time.Now()) {
		s.stopReady()
		return nil
	}
	return s.listenProbe(address)
}

func (s *server) listenProbe(address string) error {
	if s.ready != nil {
		return nil
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("감사 준비 검사 포트를 열 수 없습니다")
	}
	s.ready = ln
	s.probeOpen.Store(true)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return nil
}

// verify-bootstrap은 증거를 만들지 않는다. 직전에 독립 원장을 다시 읽는다.
func (s *server) verify(ctx context.Context, msg tongmun.Message) error {
	limited, cancel := context.WithTimeout(ctx, requestLimit)
	defer cancel()
	now := time.Now()
	if !validVerification(msg, now) || !s.monitor.base.live() {
		return s.client.Ack(limited, msg)
	}
	if err := s.monitor.tick(now); err != nil {
		return err
	}
	if err := s.monitor.save(); err != nil {
		return err
	}
	if !s.healthy(time.Now()) {
		s.stopReady()
		return s.client.Ack(limited, msg)
	}
	data, _ := json.Marshal(struct {
		Synthetic  bool   `json:"synthetic"`
		Status     string `json:"status"`
		Message    string `json:"message"`
		ManagePage bool   `json:"roleman_manage_page_200"`
		ReadState  bool   `json:"roleman_read_state_200"`
	}{Synthetic: false, Status: "ready", Message: msg.ID, ManagePage: true, ReadState: true})
	return s.replyVerification(limited, msg, data)
}
func (s *server) replyVerification(limited context.Context, msg tongmun.Message, data []byte) error {
	reply := tongmun.Message{Topic: topicIncident, ID: "auditman-" + digest(msg.Publisher, msg.ID), Kind: "report",
		OccurredAt: msg.OccurredAt, Subject: "auditman", Payload: data,
		ReplyTo: &tongmun.MessageRef{Publisher: msg.Publisher, ID: msg.ID}}
	if err := s.client.Publish(limited, reply); err != nil {
		return err
	}
	return s.client.Ack(limited, msg)
}

func validVerification(msg tongmun.Message, now time.Time) bool {
	return validAction(msg, now, actionHeartbeat)
}
func validAction(msg tongmun.Message, now time.Time, action string) bool {
	if msg.Publisher != "verify-bootstrap" || !opaqueID.MatchString(msg.ID) || msg.Kind != "command" || msg.Topic != topicObserved ||
		msg.Subject != "auditman" || msg.Recipient == nil || *msg.Recipient != "auditman" || msg.ReplyTo != nil ||
		msg.OccurredAt.After(now.Add(time.Second)) || now.Sub(msg.OccurredAt) > 20*time.Second {
		return false
	}
	var request struct {
		Synthetic bool   `json:"synthetic"`
		Source    string `json:"source"`
		Service   string `json:"service"`
		Action    string `json:"action"`
	}
	return decodeExact(msg.Payload, &request) && !request.Synthetic && request.Source == sourceRuntime && request.Service == "auditman" && request.Action == action
}
