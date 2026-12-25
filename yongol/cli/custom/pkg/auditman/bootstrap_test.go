package auditman

import (
	"context"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPreflight(t *testing.T) {
	const config = "bootstrap_only: true\n"
	if _, err := parseBaseline([]byte(config + quietBaseline)); err == nil {
		t.Fatal("설치 점검과 실측 설정 혼용")
	}
	b := startBus(t, config)
	s, err := openAudit()
	if err != nil {
		t.Fatal(err)
	}
	defer s.hangUp()
	dir := t.TempDir()
	run := func() {
		t.Helper()
		if e := s.bootstrapStep(context.Background(), dir, "127.0.0.1:0"); e != nil {
			t.Fatal(e)
		}
	}
	request := func(id, action string, synthetic bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.queue = append(b.queue, fields{"type": "delivery", "version": 1, "publisher": "verify-bootstrap", "topic": topicObserved, "subject": "auditman", "kind": "command", "recipient": "auditman", "id": id, "occurred_at": stamp(time.Now()), "payload": fields{"synthetic": synthetic, "source": "runtime", "service": "auditman", "action": action}})
		b.next()
	}
	old := strings.Repeat("a", 32)
	request(old, "heartbeat", false)
	run()
	b.want("ack " + old)
	if s.healthy(time.Now()) || s.ready == nil || !s.probeOpen.Load() {
		t.Fatal("사전 준비와 실측 혼동")
	}
	conn, e := net.DialTimeout("tcp", s.ready.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	conn.Close()
	bad := strings.Repeat("b", 32)
	request(bad, "preflight", true)
	run()
	b.want("ack " + bad)
	id := strings.Repeat("c", 32)
	request(id, "preflight", false)
	run()
	b.want("reply preflight", "ack "+id)
	b.mu.Lock()
	reply := b.accepted["auditman-"+digest("verify-bootstrap", id)]
	b.mu.Unlock()
	if !reflect.DeepEqual(reply["payload"], fields{"synthetic": false, "status": "preflight", "message": id}) || !reflect.DeepEqual(reply["reply_to"], fields{"id": id, "publisher": "verify-bootstrap"}) {
		t.Fatal("점검 응답 범위")
	}
	if e := os.WriteFile(s.monitor.path, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if s.checkBootstrap(dir) == nil {
		t.Fatal("운영 상태 경로 재사용")
	}
	b.deliver("sensor-runtime", "unrelated", time.Now(), activity(nil))
	if err := s.bootstrapStep(context.Background(), dir, "127.0.0.1:0"); err == nil {
		t.Fatal("일반 관측을 인수함")
	}
	b.quiet()
}
