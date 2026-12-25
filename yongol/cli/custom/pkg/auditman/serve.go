package auditman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

const (
	requestLimit = 15 * time.Second
	// tickEvery는 메시지가 없을 때 공백을 확인하는 간격이다.
	tickEvery  = time.Second
	retryAfter = 5 * time.Second
)

// Serve는 관측을 계속 받아 판정하고 보고한다. MsgMan에 닿지 않아도 떠서 공백을 재고, 닿으면 밀린 보고를 보낸다.
func Serve(c tm.Context, _ tm.Backing) error {
	s, err := openAudit()
	if err != nil {
		return err
	}
	s.listen(tm.GoContext(c))
	return nil
}

func openAudit() (*server, error) {
	path := os.Getenv("AUDITMAN_BASELINE")
	base, err := readBaseline(path)
	if err != nil {
		return nil, err
	}
	if base.Bootstrap {
		return &server{monitor: &monitor{base: base, path: os.Getenv("AUDITMAN_STATE")}, log: log.New(os.Stderr, "auditman: ", 0)}, nil
	}
	m, err := openMonitor(os.Getenv("AUDITMAN_STATE"), base)
	if err != nil {
		return nil, err
	}
	for _, h := range m.state.Cases {
		if !h.Resolved && m.operator == "" {
			return nil, errState
		}
	}
	return &server{monitor: m, log: log.New(os.Stderr, "auditman: ", 0)}, nil
}

func (s *server) listen(ctx context.Context) {
	m := s.monitor
	base := m.base
	if base.LogMan != nil {
		logs := make(chan logSample, 200)
		m.logs = logs
		go base.LogMan.follow(ctx, logs, m.state.LogPolicy)
	}
	s.run(ctx)
}

type server struct {
	probeOpen atomic.Bool
	ready     net.Listener
	monitor   *monitor
	client    *tongmun.Client
	log       *log.Logger
}

func (s *server) run(ctx context.Context) {
	defer s.hangUp()
	for ctx.Err() == nil {
		err := s.step(ctx)
		if err == nil || ctx.Err() != nil {
			continue
		}
		s.log.Printf("%v. 5초 뒤 다시 합니다", err)
		s.hangUp()
		select {
		case <-ctx.Done():
		case <-time.After(retryAfter):
		}
	}
}

func (s *server) hangUp() {
	s.stopReady()
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

// step은 공백을 재고, 밀린 보고를 보내고, 관측을 한 건까지 처리한다. 공백은 접속보다 먼저 재므로 끊겨 있어도 찾는다.
func (s *server) step(ctx context.Context) error {
	if s.monitor.base.Bootstrap {
		return s.bootstrapStep(ctx, "/audit/emergency", ":8082")
	}
	if err := s.monitor.tick(time.Now()); err != nil {
		return err
	}
	if err := s.monitor.save(); err != nil {
		return err
	}
	if s.client == nil {
		client, err := dial(ctx)
		if err != nil {
			return err
		}
		s.client = client
		s.log.Print("MsgMan에 접속했습니다")
	}
	if err := s.flush(ctx); err != nil {
		return err
	}
	if err := s.updateReady(":8081"); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, tickEvery)
	msg, err := s.client.Receive(wait)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("관측을 받지 못했습니다: %w", err)
	}
	if msg.Publisher == "verify-bootstrap" {
		return s.verify(ctx, msg)
	}
	if err := s.monitor.observe(msg, time.Now()); err != nil {
		return err
	}
	if err := s.monitor.save(); err != nil {
		return err
	}
	// 보고가 모두 접수된 뒤에만 확인한다. 그 전에 끊기면 MsgMan이 관측을 다시 보낸다.
	if err := s.flush(ctx); err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, requestLimit)
	defer cancel()
	if err := s.client.Ack(limited, msg); err != nil {
		return fmt.Errorf("관측을 확인하지 못했습니다: %w", err)
	}
	return nil
}

// flush는 밀린 보고를 순서대로 발행한다. 상태에 적은 보고만 보낸다.
func (s *server) flush(ctx context.Context) error {
	for len(s.monitor.state.Outbox) > 0 {
		o := s.monitor.state.Outbox[0]
		limited, cancel := context.WithTimeout(ctx, requestLimit)
		msg := tongmun.Message{
			ID: o.ID, Topic: topicIncident, Subject: o.Subject, OccurredAt: o.OccurredAt, Payload: o.Payload,
		}
		if o.Operator != "" || o.Case != "" {
			msg.Kind = "report"
			msg.Recipient = &o.Operator
		}
		err := s.client.Publish(limited, msg)
		cancel()
		if err != nil {
			return fmt.Errorf("사건을 보고하지 못했습니다: %w", err)
		}
		s.monitor.sent()
		if err := s.monitor.save(); err != nil {
			return err
		}
	}
	return nil
}

// dial은 TONGMUN_CLIENT_* 환경변수로 MsgMan에 상호 TLS로 접속한다.
func dial(ctx context.Context) (*tongmun.Client, error) {
	ca, err := os.ReadFile(os.Getenv("TONGMUN_CLIENT_CA_FILE"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("MsgMan 서버 CA를 읽지 못했습니다")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("TONGMUN_CLIENT_CERT_FILE"), os.Getenv("TONGMUN_CLIENT_KEY_FILE"))
	if err != nil {
		return nil, errors.New("MsgMan 클라이언트 인증서를 읽지 못했습니다")
	}
	limited, cancel := context.WithTimeout(ctx, requestLimit)
	defer cancel()
	client, err := tongmun.Connect(limited, tongmun.Config{
		URL: os.Getenv("TONGMUN_CLIENT_URL"), Instance: os.Getenv("TONGMUN_CLIENT_INSTANCE"),
		Publish: []string{topicIncident}, Subscribe: []string{topicObserved},
		// 필수 관측은 전량 받는다. 재등록할 때도 이 인스턴스의 선택 조건을 비운다.
		SubscriptionRules: []tongmun.SubscriptionRule{},
		RootCAs:           roots, ClientCertificate: &cert,
	})
	if err != nil {
		return nil, fmt.Errorf("MsgMan에 접속하지 못했습니다: %w", err)
	}
	return client, nil
}
