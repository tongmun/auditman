package auditman

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// 첫 설치만 위한 점검이다. 운영 원장과 사건 번호를 만들거나 실측 준비 포트를 열지 않는다.
func (s *server) checkBootstrap(dir string) error {
	path := s.monitor.path
	if !filepath.IsAbs(path) || !filepath.IsAbs(dir) || covers(dir, path) {
		return errState
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errState
	}
	for _, target := range []string{path + ".preflight", filepath.Join(dir, ".preflight")} {
		if err := writeSnapshot(target, []byte("preflight\n")); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) bootstrapStep(ctx context.Context, dir, address string) error {
	if s.client == nil {
		if err := s.checkBootstrap(dir); err != nil {
			return err
		}
		client, err := dial(ctx)
		if err != nil {
			return err
		}
		s.client = client
	}
	if syscall.Access(dir, 3) != nil || syscall.Access(filepath.Dir(s.monitor.path), 3) != nil {
		return errState
	}
	if err := s.listenProbe(address); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, tickEvery)
	msg, err := s.client.Receive(wait)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	if err != nil {
		return errors.New("설치 점검 연결 종료")
	}
	if msg.Publisher != "verify-bootstrap" {
		return errors.New("설치 점검 중 일반 관측 인수 보류")
	}
	limited, stop := context.WithTimeout(ctx, requestLimit)
	defer stop()
	if !validAction(msg, time.Now(), "preflight") {
		return s.client.Ack(limited, msg)
	}
	if err := s.checkBootstrap(dir); err != nil {
		return err
	}
	data, err := json.Marshal(struct {
		Synthetic bool   `json:"synthetic"`
		Status    string `json:"status"`
		Message   string `json:"message"`
	}{false, "preflight", msg.ID})
	if err != nil {
		return err
	}
	return s.replyVerification(limited, msg, data)
}
