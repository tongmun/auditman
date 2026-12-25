package auditman

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// 자료는 전부 시험용이다. 실제 입력의 계약과 구별 조건을 로컬 모의 서비스로만 확인한다.
func TestPrivateReadiness(t *testing.T) {
	cfg, yaml := fileAudit(t)
	cfg.Live = true
	yaml += "  live: true\n"
	b := startBus(t, yaml)
	base, err := parseBaseline([]byte(yaml))
	if err != nil || !base.live() {
		t.Fatal("실관측 모드 설정 실패")
	}
	m, err := openMonitor(os.Getenv("AUDITMAN_STATE"), base)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Second)
	writeBatch(t, cfg, now, false, []confirmation{}, true)
	if _, err := cfg.read(); err == nil {
		t.Fatal("합성 증거 허용")
	}
	if err := os.Chmod(cfg.EvidenceDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(cfg.EvidenceDir, 0700) })
	for _, file := range []string{"publisher", "authority", "receiver", "probe", "operator"} {
		path := filepath.Join(cfg.EvidenceDir, file+".json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		replaced := strings.Replace(string(data), `"synthetic":true`, `"synthetic":false`, 1)
		replaced = strings.Replace(replaced, stamp(now.Add(-time.Hour)), stamp(now.Add(-time.Second)), 1)
		if err := os.WriteFile(path, []byte(replaced), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cfg.read(); err == nil {
		t.Fatal("필수 실측 일곱 항목 생략 허용")
	}
	proof := fields{"front_home_200": true, "decision_connected": true, "trman_catalog_200": true, "roleman_manage_page_200": true, "roleman_read_state_200": true, "gateman_enforcing": true, "admin_authenticated": true, "down": false}
	writeProbe := func() {
		path := filepath.Join(cfg.EvidenceDir, "probe.json")
		data, _ := json.Marshal(fields{"synthetic": false, "at": stamp(now), "rows": []fields{proof}})
		if os.Chmod(path, 0600) != nil || os.WriteFile(path, data, 0600) != nil || os.Chmod(path, 0400) != nil {
			t.Fatal("모의 증거 쓰기 실패")
		}
	}
	for _, key := range []string{"roleman_manage_page_200", "roleman_read_state_200"} {
		delete(proof, key)
		writeProbe()
		if _, err := cfg.read(); err == nil {
			t.Fatalf("실측 %s 누락 허용", key)
		}
		proof[key] = true
	}
	update := func() {
		writeProbe()
		m.mustTick(t, time.Now())
		if err := m.save(); err != nil {
			t.Fatal(err)
		}
	}
	update()
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := &server{client: c, monitor: m}
	defer s.hangUp()
	if s.healthy(time.Now()) {
		t.Fatal("활동 없이 준비 완료")
	}
	f := activity(fields{"synthetic": false})
	msg := message("sensor-runtime", "m1", now, f)
	if _, j, err := assess(base, message("sensor-runtime", "test", now, activity(nil)), time.Now()); err != nil || j != judgedMalformed {
		t.Fatal("합성 관측 허용")
	}
	delete(f, "synthetic")
	if _, j, err := assess(base, message("sensor-runtime", "test", now, f), time.Now()); err != nil || j != judgedMalformed {
		t.Fatal("표시 없는 관측 허용")
	}
	id := strings.Repeat("a", 32)
	to := "auditman"
	req := message("verify-bootstrap", id, now, fields{"synthetic": false, "source": "runtime", "service": "auditman", "action": "heartbeat"})
	req.Subject, req.Kind, req.Recipient = "auditman", "command", &to
	if !validVerification(req, time.Now()) || validVerification(req, now.Add(time.Minute)) {
		t.Fatal("검증 요청 신선도 오류")
	}
	if s.healthy(time.Now()) || len(m.lastActivity) != 0 {
		t.Fatal("검증 요청이 건강 증거가 됨")
	}
	m.mustObserve(t, msg, time.Now())
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	for key := range proof {
		if key == "down" {
			continue
		}
		proof[key] = false
		update()
		if s.healthy(time.Now()) {
			t.Fatalf("필수 증거 %s 거짓인데 준비 완료", key)
		}
		proof[key] = true
	}
	update()
	if !s.healthy(time.Now()) || s.healthy(now.Add(2*time.Hour)) {
		t.Fatal("증거 신선도 확인 실패")
	}
	if err := s.updateReady("127.0.0.1:0"); err != nil || s.ready == nil || !s.probeOpen.Load() {
		t.Fatal("준비 검사 열기 실패")
	}
	conn, err := net.DialTimeout("tcp", s.ready.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	verify := func(id string) {
		t.Helper()
		b.mu.Lock()
		b.queue = append(b.queue, fields{"type": "delivery", "version": 1, "publisher": req.Publisher, "topic": req.Topic, "subject": req.Subject, "kind": req.Kind, "recipient": to, "id": id, "occurred_at": stamp(now), "payload": req.Payload})
		b.next()
		b.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		received, err := c.Receive(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.verify(ctx, received); err != nil {
			t.Fatal(err)
		}
	}
	for i, key := range []string{"roleman_manage_page_200", "roleman_read_state_200"} {
		proof[key] = false
		writeProbe()
		rejected := fmt.Sprintf("%032x", i+1)
		verify(rejected)
		b.want("ack " + rejected)
		if s.ready != nil || s.probeOpen.Load() || s.healthy(time.Now()) {
			t.Fatalf("%s 실패 뒤 준비 상태 유지", key)
		}
		proof[key] = true
	}
	writeProbe()
	verify(id)
	b.want("reply ready", "ack "+id)
	b.mu.Lock()
	reply := b.accepted["auditman-"+digest(req.Publisher, id)]
	b.mu.Unlock()
	if !reflect.DeepEqual(reply["reply_to"], fields{"id": id, "publisher": req.Publisher}) || !reflect.DeepEqual(reply["payload"], fields{"synthetic": false, "status": "ready", "message": id, "roleman_manage_page_200": true, "roleman_read_state_200": true}) {
		t.Fatal("검증 회신 범위 오류")
	}
	s.hangUp()
	if s.ready != nil || s.probeOpen.Load() || s.healthy(time.Now()) {
		t.Fatal("연결 종료 뒤 준비 상태 유지")
	}
	if _, err := openMonitor(os.Getenv("AUDITMAN_STATE"), mustBaseline(t)); err == nil {
		t.Fatal("실관측 상태 파일 재사용")
	}
}

// 실제 통문 SDK가 합성 관측을 받아 독립 기준과 대조하고 보고한 뒤 확인한다.
func TestServeIntegrity(t *testing.T) {
	hash := strings.Repeat("1", 64)
	doc := fmt.Sprintf(`{"format":"yongol-audit/v1","service":"web-demo","version":"1.0.0","files":[{"path":"bin/web","sha256":"%s"}],"database":null,"user_input":null,"egress":null,"writable":[],"processes":null,"security":null,"image_digest":null,"admin_roles":null}`, hash)
	path := filepath.Join(t.TempDir(), "signed-reference.json")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	setup := fmt.Sprintf(`
services:
  - name: web-demo
    publishers: {integrity: sensor-integrity}
    silence: 1h
    baseline_path: "%s"
    baseline_sha256: "%x"
`, path, sha256.Sum256([]byte(doc)))
	b := startBus(t, setup)
	stop := serving(t)
	now := time.Now()
	b.deliver("sensor-integrity", "off", now, activity(fields{"source": "integrity", "action": "stored_xss", "object": "blog.public.posts.body"}))
	b.deliver("sensor-integrity", "same", now, activity(fields{"source": "integrity", "action": "file_check", "object": "bin/web", "detail": fields{"sha256": hash}}))
	b.deliver("sensor-integrity", "diff", now, activity(fields{"source": "integrity", "action": "file_change", "object": "bin/web", "detail": fields{"sha256": strings.Repeat("2", 64)}}))
	b.want("ack off", "ack same", "publish unexplained open", "ack diff")
	stop()
	b.quiet()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range b.accepted {
		p := f["payload"].(map[string]any)
		raw, _ := json.Marshal(p)
		if p["reason"] == nil || strings.Contains(string(raw), "bin/web") || strings.Contains(string(raw), strings.Repeat("2", 64)) {
			t.Fatal("사건 근거 누락 또는 관측 원문 노출")
		}
	}
}

// bus는 시험에서만 쓰는 모의 MsgMan이다. 상호 TLS, 미확인 배달 한 건, 재접속 뒤의 재배달,
// 같은 ID의 다른 내용 거절을 MsgMan의 계약대로 흉내 낸다.
type bus struct {
	t      *testing.T
	events chan string // "publish 종류 상태"와 "ack ID"를 온 순서대로 담는다

	mu       sync.Mutex
	queue    []fields // ack하지 않은 배달
	conn     *websocket.Conn
	held     bool
	accepted map[string]fields
	fault    string // 다음 publish 하나에 낼 장애. "끊김"은 저장한 뒤 응답 없이 끊는다
	register fields
	// 시험용 Service는 새 WSS 연결을 세 논리 파드에 차례로 배정한다.
	connections int
	pods        [3]int
	lostSignal  bool
}

func (b *bus) deliver(publisher, id string, at time.Time, payload fields) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.queue = append(b.queue, fields{"type": "delivery", "version": 1, "publisher": publisher, "id": id,
		"topic": topicObserved, "occurred_at": at.UTC().Format(time.RFC3339Nano), "subject": "synthetic", "payload": payload})
	if b.lostSignal {
		return
	}
	b.next()
}

// next는 b.mu를 잡고 부른다.
func (b *bus) next() {
	if b.conn != nil && !b.held && len(b.queue) > 0 {
		b.held = true
		b.write(b.queue[0])
	}
}

func (b *bus) write(f fields) {
	data, _ := json.Marshal(f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b.conn.Write(ctx, websocket.MessageText, data)
}

func (b *bus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/ws" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
		http.Error(w, "mTLS required", http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	pod := b.connections % len(b.pods)
	b.connections++
	b.mu.Unlock()
	b.servePod(pod, w, r)
}

func (b *bus) servePod(pod int, w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	b.mu.Lock()
	b.pods[pod]++
	b.mu.Unlock()
	for {
		_, data, err := conn.Read(r.Context())
		var f fields
		if err != nil || json.Unmarshal(data, &f) != nil {
			break
		}
		if !b.handle(conn, f) {
			break
		}
	}
	b.mu.Lock()
	if b.conn == conn {
		b.conn = nil
	}
	b.mu.Unlock()
}

func TestMsgManThreePodsLedgerRecovery(t *testing.T) {
	b := startBus(t, quietBaseline)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := os.Getenv("AUDITMAN_STATE")
	base, err := readBaseline(os.Getenv("AUDITMAN_BASELINE"))
	if err != nil {
		t.Fatal(err)
	}
	connect := func() *server {
		m, err := openMonitor(path, base)
		if err != nil {
			t.Fatal(err)
		}
		c, err := dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s := &server{monitor: m, client: c, log: log.New(io.Discard, "", 0)}
		t.Cleanup(s.hangUp)
		return s
	}
	first := connect()
	b.mu.Lock()
	b.lostSignal = true
	b.fault = "끊김"
	b.mu.Unlock()
	now := time.Now()
	b.deliver("sensor-runtime", "observation-1", now, activity(fields{"object": "other"}))
	b.mu.Lock()
	if b.held || len(b.queue) != 1 {
		b.mu.Unlock()
		t.Fatal("통지 없이 배달하거나 원장 누락")
	}
	// 파드의 주기적 조회 한 번을 모의한다. 원장에 저장된 동일 건을 다시 읽는다.
	b.next()
	b.mu.Unlock()
	if err := first.step(ctx); err == nil {
		t.Fatal("접수 응답 유실을 재현하지 못함")
	}
	b.want("publish unexplained open")
	first.hangUp()
	second := connect()
	if err := second.step(ctx); err != nil {
		t.Fatal(err)
	}
	b.want("ack observation-1")
	second.hangUp()
	third := connect()
	b.deliver("sensor-runtime", "observation-2", now, activity(fields{"object": "other"}))
	b.mu.Lock()
	b.next()
	b.mu.Unlock()
	if err := third.step(ctx); err != nil {
		t.Fatal(err)
	}
	b.want("ack observation-2")
	b.quiet()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pods != [3]int{1, 1, 1} || len(b.queue) != 0 || len(b.accepted) != 1 {
		t.Fatal("파드 교체 후 보고 중복 또는 확인 누락")
	}
}

// handle은 연결을 이어 갈지 알려 준다.
func (b *bus) handle(conn *websocket.Conn, f fields) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch f["type"] {
	case "register":
		if !reflect.DeepEqual(f["subscription_rules"], []any{}) || !reflect.DeepEqual(f["subscribe"], []any{topicObserved}) {
			b.t.Error("필수 감사는 재접속 때도 audit.observed 전량 구독과 빈 선택 규칙을 명시해야 합니다")
		}
		b.conn, b.held, b.register = conn, false, f
		b.write(fields{"type": "registered", "version": 1, "instance": f["instance"]})
		b.next()
	case "publish":
		id := f["id"].(string)
		fault := b.fault
		b.fault = ""
		if old, ok := b.accepted[id]; fault == "거절" || ok && !reflect.DeepEqual(old, f) {
			b.events <- "거절"
			b.write(fields{"type": "error", "version": 1, "code": "message_conflict"})
			return true
		}
		if _, ok := b.accepted[id]; !ok {
			p := f["payload"].(map[string]any)
			if f["reply_to"] != nil {
				b.events <- "reply " + p["status"].(string)
			} else {
				b.events <- "publish " + p["kind"].(string) + " " + p["status"].(string)
			}
		}
		b.accepted[id] = f
		if fault == "끊김" {
			return false
		}
		b.write(fields{"type": "accepted", "version": 1, "instance": f["publisher"], "publisher": f["publisher"], "id": id})
	case "ack":
		if !b.held || b.queue[0]["id"] != f["id"] || b.queue[0]["publisher"] != f["publisher"] {
			b.t.Errorf("배달하지 않은 메시지의 ack")
			return false
		}
		b.events <- "ack " + f["id"].(string)
		b.queue, b.held = b.queue[1:], false
		b.write(fields{"type": "acked", "version": 1, "publisher": f["publisher"], "id": f["id"]})
		b.next()
	default:
		b.t.Errorf("모르는 종류 %v", f["type"])
	}
	return true
}

func (b *bus) want(events ...string) {
	b.t.Helper()
	for _, want := range events {
		select {
		case got := <-b.events:
			if got != want {
				b.t.Fatalf("MsgMan이 받은 것 = %q, 기대 = %q", got, want)
			}
		case <-time.After(15 * time.Second):
			b.t.Fatalf("%q가 오지 않음", want)
		}
	}
}

func (b *bus) quiet() {
	b.t.Helper()
	select {
	case got := <-b.events:
		b.t.Fatalf("더 받은 것 = %q", got)
	default:
	}
}

// startBus는 모의 MsgMan을 띄우고 AuditMan의 환경변수를 임시 폴더의 합성 인증서로 채운다.
func startBus(t *testing.T, base string) *bus {
	t.Helper()
	dir := t.TempDir()
	file := func(env, name string, data []byte) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(env, path)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// 자기 서명 인증서 하나를 CA, 서버, 클라이언트에 함께 쓴다.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	b := &bus{t: t, events: make(chan string, 100), accepted: map[string]fields{}}
	s := httptest.NewUnstartedServer(b)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	s.StartTLS()
	t.Cleanup(s.Close)

	file("TONGMUN_CLIENT_CA_FILE", "ca", certPEM)
	file("TONGMUN_CLIENT_CERT_FILE", "cert", certPEM)
	file("TONGMUN_CLIENT_KEY_FILE", "key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	file("AUDITMAN_BASELINE", "baseline", []byte(base))
	t.Setenv("AUDITMAN_STATE", filepath.Join(dir, "state"))
	t.Setenv("TONGMUN_CLIENT_URL", "wss://"+s.Listener.Addr().String()+"/ws")
	t.Setenv("TONGMUN_CLIENT_INSTANCE", "auditman")
	return b
}

// serving은 Serve를 띄우고 멈추는 함수를 돌려준다. 생성된 CLI처럼 취소할 수 있는 맥락을 준다.
func serving(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(struct {
			context.Context
			*tm.MapContext
		}{ctx, tm.NewContext()}, nil)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("Serve가 끝나지 않음")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

const quietBaseline = `
services:
  - name: web-demo
    publishers: {runtime: sensor-runtime}
    silence: 1h
    versions: {1.0.0: {exec: [doc-converter]}}
`

func TestServeReportsBeforeAck(t *testing.T) {
	b := startBus(t, quietBaseline)
	now := time.Now()
	shell := activity(fields{"object": "sh"})
	b.deliver("sensor-runtime", "m-1", now, activity(nil))
	b.deliver("sensor-runtime", "m-2", now, shell)
	stop := serving(t)
	b.want("ack m-1", "publish unexplained open", "ack m-2")
	b.mu.Lock()
	r := b.register
	b.mu.Unlock()
	if !reflect.DeepEqual(r["publish"], []any{topicIncident}) || !reflect.DeepEqual(r["subscribe"], []any{topicObserved}) {
		t.Errorf("등록 = %v", r)
	}

	// MsgMan이 보고를 저장하고 응답 전에 끊겨도, 같은 보고를 다시 보내고 재배달을 확인한다.
	b.mu.Lock()
	b.fault = "끊김"
	b.mu.Unlock()
	b.deliver("sensor-runtime", "m-3", now, activity(fields{"object": "curl"}))
	b.want("publish unexplained open", "ack m-3")

	// 보고를 거절당하면 확인하지 않는다. 다시 접속해 보고한 뒤에 확인한다.
	b.mu.Lock()
	b.fault = "거절"
	b.mu.Unlock()
	b.deliver("stranger", "m-4", now, activity(nil))
	b.want("거절", "publish untrusted open", "ack m-4")

	// 다시 시작해도 같은 관측의 재배달을 새로 보고하지 않는다.
	stop()
	b.deliver("sensor-runtime", "m-2", now, shell)
	b.deliver("sensor-runtime", "m-5", now, activity(fields{"object": "sh", "evidence": "falco-2"}))
	stop = serving(t)
	b.want("ack m-2", "publish unexplained repeated", "ack m-5")
	stop()
	b.quiet()
}

func TestOperatorAcceptanceIsNotResolution(t *testing.T) {
	b := startBus(t, quietBaseline)
	path := os.Getenv("AUDITMAN_STATE")
	m := newMonitor(t, path)
	m.operator = "watch-operator"
	m.witness = &witness{emergencyDir: filepath.Join(t.TempDir(), "absent")}
	msg := message("sensor-runtime", "watch-1", noon, activity(fields{"object": "other"}))
	m.mustObserve(t, msg, noon)
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	o := m.state.Outbox[0]
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := &server{monitor: m, client: c}
	if err := s.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.want("publish unexplained open")
	if !m.needEmergency {
		t.Fatal("독립 경로 실패 후 재시도 누락")
	}
	b.mu.Lock()
	frame := b.accepted[o.ID]
	b.mu.Unlock()
	if frame["recipient"] != "watch-operator" || frame["kind"] != "report" {
		t.Fatal("지정 보고가 전역으로 바뀜")
	}
	restarted := newMonitor(t, path)
	h := restarted.state.Cases[o.Case]
	if h == nil || !h.Accepted || h.Taken || h.Resolved || h.Report != o.ID {
		t.Fatal("운영자 인수 없이 종결 또는 재시작 후 미결 소실")
	}
}

func TestWitnessSurvivesBrokerOutage(t *testing.T) {
	b := startBus(t, quietBaseline)
	address := os.Getenv("TONGMUN_CLIENT_URL")
	t.Setenv("TONGMUN_CLIENT_URL", "wss://127.0.0.1:1/ws")
	stale, down := true, true
	w := &witness{operator: "operator", emergencyDir: t.TempDir(), grace: time.Minute, read: func() (evidenceSnapshot, error) {
		at := time.Now().Add(-time.Second)
		if stale {
			at = at.Add(-time.Hour)
		}
		return evidenceSnapshot{at: at, down: down}, nil
	}}
	restart := func() *server {
		m := newMonitor(t, os.Getenv("AUDITMAN_STATE"))
		m.witness, m.operator = w, w.operator
		return &server{monitor: m, log: log.New(io.Discard, "", 0)}
	}
	s := restart()
	if s.step(context.Background()) == nil {
		t.Fatal("장애 모의 실패")
	}
	stale = false
	if s.step(context.Background()) == nil {
		t.Fatal("장애 모의 실패")
	}
	list, err := os.ReadDir(w.emergencyDir)
	if err != nil || len(list) != 2 {
		t.Fatal("중개기 없이 증거 공백과 장애를 독립 기록하지 못했습니다")
	}
	s = restart()
	if s.step(context.Background()) == nil {
		t.Fatal("장애 모의 실패")
	}
	down = false
	t.Setenv("TONGMUN_CLIENT_URL", address)
	defer s.hangUp()
	b.deliver("sensor-runtime", "heartbeat-1", time.Now(), heartbeat("web-demo", "runtime"))
	if err := s.step(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.want("publish msgman open", "publish msgman recovered", "publish msgman open", "publish msgman recovered", "ack heartbeat-1")
	b.quiet()
	for _, h := range s.monitor.state.Cases {
		if !h.Accepted || h.Resolved || h.Taken {
			t.Fatal("보고 접수와 인수 혼동")
		}
	}
}

// 관측이 하나도 오지 않아도 타이머가 공백을 보고한다.
func TestServeDetectsSilence(t *testing.T) {
	b := startBus(t, strings.Replace(quietBaseline, "1h", "2s", 1))
	stop := serving(t)
	b.want("publish gap open")
	b.deliver("sensor-runtime", "h-1", time.Now(), heartbeat("web-demo", "runtime"))
	b.want("publish gap recovered", "ack h-1", "publish gap open")
	stop()
	b.quiet()
}

// MsgMan에 닿지 않는 동안 생긴 공백도 상태에 남고, 다시 떴을 때 보고한다.
func TestServeKeepsGapWhileDisconnected(t *testing.T) {
	b := startBus(t, strings.Replace(quietBaseline, "1h", "1s", 1))
	address := os.Getenv("TONGMUN_CLIENT_URL")
	t.Setenv("TONGMUN_CLIENT_URL", "wss://127.0.0.1:1/ws")
	stop := serving(t)
	deadline := time.Now().Add(15 * time.Second)
	for data := []byte(nil); !strings.Contains(string(data), `"outbox":[{`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("끊긴 동안 공백을 적지 않음")
		}
		data, _ = os.ReadFile(os.Getenv("AUDITMAN_STATE"))
	}
	stop()
	t.Setenv("TONGMUN_CLIENT_URL", address)
	stop = serving(t)
	b.want("publish gap open")
	stop()
	b.quiet()
}
