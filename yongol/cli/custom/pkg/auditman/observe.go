package auditman

import (
	"encoding/json"
	"os"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

// Funcs는 Tangdown에서 부르는 함수 목록이다.
var Funcs = tm.Registry{
	"AuditPage":  {Fn: AuditPage, Usage: "in: {email: string, trace: string, local-origin: string}\nout: {content: string, policy: string}\n"},
	"Open":       {Fn: Open},
	"Close":      {Fn: Close},
	"CommandSet": {Fn: CommandSet, Usage: "in: {email: string, trace: string}\nout: {service: string, commands: any}\n"},
	"ReadStatus": {Fn: ReadStatus, Usage: "in: {email: string, trace: string, service: string}\nout: {service: string, observed-at: string, count: int64, last: any, gap: bool}\n"},
	"Observe":    {Fn: Observe, Usage: "in:\n  input: string\nout:\n  judgment: string\n"},
}

// Observe는 합성 관측 한 건을 판정한다. MsgMan에 연결하지 않고 저장하지 않는다.
func Observe(c tm.Context, b tm.Backing) error {
	input, err := tm.Arg[string](c, b, "input")
	if err != nil {
		return errInput
	}
	var in struct {
		Publisher  string          `json:"publisher"`
		ID         string          `json:"id"`
		OccurredAt time.Time       `json:"occurred_at"`
		Payload    json.RawMessage `json:"payload"`
	}
	if err := decodeStrict([]byte(input), &in); err != nil {
		return err
	}
	if in.Publisher == "" || in.ID == "" || in.OccurredAt.IsZero() || len(in.Payload) == 0 {
		return errInput
	}
	base, err := readBaseline(os.Getenv("AUDITMAN_BASELINE"))
	if err != nil {
		return err
	}
	if base.live() || base.Bootstrap {
		return errInput
	}
	_, judged, err := assess(base, tongmun.Message{
		Publisher: in.Publisher, ID: in.ID, Topic: topicObserved, OccurredAt: in.OccurredAt, Payload: in.Payload,
	}, time.Now())
	if err != nil {
		return err
	}
	return b.Set(c, "judgment", string(judged))
}
