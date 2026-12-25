package auditman

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"

	"auditman/internal/tangdown/cli/services/policy"
)

const (
	topicObserved = "audit.observed"
	topicIncident = "audit.incident"

	sourceRuntime    = "runtime"    // 런타임 센서의 실행 기록
	sourceKubernetes = "kubernetes" // Kubernetes 감사 로그
	sourceIntegrity  = "integrity"  // 승인된 배포와 저장 자료에 대한 독립 관측

	actionHeartbeat = "heartbeat" // 활동이 없어도 수집기가 살아 있음을 알린다

	// clockSkew를 넘게 앞선 시각은 받지 않는다. 미래의 관측은 공백을 가린다.
	clockSkew = time.Minute
)

// actions는 출처마다 받는 활동이다. 출처가 다르면 서로 대신하지 않는다.
var actions = map[string][]string{
	sourceRuntime:    {"exec", "connect", "write"},
	sourceKubernetes: {"deploy"},
	sourceIntegrity:  {"file_create", "file_change", "file_delete", "file_check", "bulk_change", "stored_xss", "db_schema", "admin_role", "process", "egress", "write", "security"},
}

// identifierPattern에는 공백, =, @, ?가 없다. 명령줄, 환경변수 대입, 메일 주소, 쿼리는 통과하지 못한다.
var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9._:/-]{0,127}$`)

func identifier(values ...string) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return !identifierPattern.MatchString(v) })
}

func validObject(action, value string) bool {
	switch action {
	case "file_create", "file_change", "file_delete", "file_check", "bulk_change", "process":
		return len(value) <= 4096 && cleanPath(value) && !strings.ContainsAny(value, "\x00\r\n")
	}
	return identifier(value)
}

// observation은 audit.observed의 payload다. 식별자만 담고, 모르는 항목이 있으면 받지 않는다.
type observation struct {
	Detail    *json.RawMessage `json:"detail,omitempty"`
	reason    string
	Synthetic bool   `json:"synthetic"`
	Source    string `json:"source"`
	Service   string `json:"service"`
	Action    string `json:"action"`
	Version   string `json:"version"`  // 배포 버전
	Target    string `json:"target"`   // 파드나 워크로드
	Object    string `json:"object"`   // 실행 파일, 목적지, 바뀐 파일이나 배포물의 이름
	Actor     string `json:"actor"`    // 작업 주체
	Evidence  string `json:"evidence"` // 센서 쪽 원본 기록의 번호
}

// parseObservation은 계약을 지킨 관측만 돌려준다.
func parseObservation(m tongmun.Message, now time.Time, live bool) (observation, bool) {
	var o observation
	if m.Topic != topicObserved || m.OccurredAt.IsZero() || m.OccurredAt.After(now.Add(clockSkew)) {
		return observation{}, false
	}
	var required struct {
		Synthetic *bool `json:"synthetic"`
	}
	if decodeStrict(m.Payload, &o) != nil || json.Unmarshal(m.Payload, &required) != nil || required.Synthetic == nil || o.Synthetic == live || !identifier(o.Service) || actions[o.Source] == nil {
		return observation{}, false
	}
	if o.Action == actionHeartbeat {
		bare := observation{Synthetic: !live, Source: o.Source, Service: o.Service, Action: o.Action}
		return o, o == bare
	}
	ok := slices.Contains(actions[o.Source], o.Action) && identifier(o.Version, o.Target, o.Actor, o.Evidence) && validObject(o.Action, o.Object)
	if o.Detail != nil && (o.Source != sourceIntegrity || o.Action == "stored_xss") {
		return observation{}, false
	}
	if !ok {
		return observation{}, false
	}
	return o, true
}

// decodeStrict는 모르는 항목과 뒤에 붙은 값을 거절한다. 오류에 입력을 담지 않는다.
func decodeStrict(data []byte, out any) error {
	if !utf8.Valid(data) {
		return errInput
	}
	keys := json.NewDecoder(bytes.NewReader(data))
	if t, err := keys.Token(); err != nil || t != json.Delim('{') {
		return errInput
	}
	seen := map[string]bool{}
	for keys.More() {
		t, err := keys.Token()
		key, ok := t.(string)
		var raw json.RawMessage
		if err != nil || !ok || key != strings.ToLower(key) || seen[key] || keys.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return errInput
		}
		seen[key] = true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil {
		return errInput
	}
	if _, err := dec.Token(); err != io.EOF {
		return errInput
	}
	return nil
}

var (
	errInput  = errors.New("합성 관측의 형식이 다릅니다")
	errPolicy = errors.New("정책을 판정하지 못했습니다")
)

// judgment는 관측 한 건의 판정이다.
type judgment string

const (
	judgedAlive       judgment = "alive"
	judgedExplained   judgment = "explained"
	judgedUnexplained judgment = "unexplained"
	judgedUnversioned judgment = "unversioned"
	judgedUntrusted   judgment = "untrusted"
	judgedMalformed   judgment = "malformed"
)

// assess는 관측을 기준과 대조한 사실을 만들고 정책에 판정을 맡긴다.
func assess(b *baseline, m tongmun.Message, now time.Time) (observation, judgment, error) {
	o, valid := parseObservation(m, now, b.live())
	s := b.service(o.Service)
	allowed, known := s.Versions[o.Version]
	facts := map[string]any{
		"publisher": b.registered(m.Publisher),
		"valid":     valid,
		"active":    o.Action != actionHeartbeat,
		"known":     known,
		"planned":   o.Source == sourceRuntime && slices.Contains(allowed[o.Action], o.Object),
	}
	if valid {
		facts["publisher"] = m.Publisher != "" && s.Publishers[o.Source] == m.Publisher
	}
	approved, err := matchApproval(b, o, m.OccurredAt)
	if err != nil {
		return o, "", err
	}
	facts["approved"] = approved
	// 발행자와 관측 계약을 먼저 확인해야 외부 자료를 읽을 수 있다.
	if valid && facts["publisher"] == true && o.Source == sourceIntegrity && o.Action != actionHeartbeat {
		return assessIntegrity(s, o, approved)
	}

	for _, c := range []struct {
		check verdict
		then  judgment
	}{
		{policy.CheckingUntrusted, judgedUntrusted},
		{policy.CheckingMalformed, judgedMalformed},
		{policy.CheckingUnversioned, judgedUnversioned},
		{policy.CheckingUnexplained, judgedUnexplained},
		{policy.CheckingObserved, judgedExplained},
	} {
		held, err := holds(c.check, "observation", facts)
		if err != nil {
			return o, "", err
		}
		if held {
			if c.then == judgedExplained && o.Action == actionHeartbeat {
				return o, judgedAlive, nil
			}
			return o, c.then, nil
		}
	}
	return o, "", errPolicy
}

func assessIntegrity(s service, o observation, approved bool) (observation, judgment, error) {
	if o.Action == "stored_xss" && !s.StoredXSSEnabled {
		return o, judgedSkipped, nil
	}
	ref := loadBaseline(s.BaselinePath, s.BaselineSHA256, o.Service, o.Version)
	detail := json.RawMessage("{}")
	if o.Detail != nil {
		detail = *o.Detail
	}
	if o.Action == "stored_xss" {
		if ref == nil || !ref.includesInput(o.Object) || s.readFixture == nil {
			o.reason = "baseline_or_fixture_unavailable"
			return o, judgedUnversioned, nil
		}
		body, err := s.readFixture(o.Evidence)
		if err != nil {
			o.reason = "fixture_unavailable"
			return o, judgedUnversioned, nil
		}
		detail = body
	}
	result, reason := inspectIntegrity(ref, o.Action, o.Object, detail, approved, s.StoredXSSEnabled)
	o.reason = reason
	o.Detail = nil
	return o, judgment(result), nil
}

// matchApproval은 승인한 배포 가운데 네 가지가 모두 맞는 한 건이 있는지 본다.
func matchApproval(b *baseline, o observation, at time.Time) (bool, error) {
	for _, a := range b.Approvals {
		held, err := holds(policy.CheckingApproved, "approval", map[string]any{
			"target": a.Service == o.Service && a.Version == o.Version && a.Target == o.Target && a.Object == o.Object,
			"action": a.Action == o.Action,
			"actor":  a.Actor == o.Actor,
			"time":   !at.Before(a.From) && at.Before(a.Until),
		})
		if held || err != nil {
			return held, err
		}
	}
	return false, nil
}

type verdict = func(tm.Context, tm.Backing) (float64, any)

// holds는 사안이 성립하는지 본다. 정책의 실패를 불성립으로 보지 않는다.
func holds(check verdict, group string, facts map[string]any) (held bool, err error) {
	defer func() {
		if recover() != nil {
			held, err = false, errPolicy
		}
	}()
	c := tm.NewContext()
	c.Set(group, facts)
	score, detail := check(c, nil)
	if _, failed := detail.(error); failed {
		return false, errPolicy
	}
	return score > 0, nil
}
