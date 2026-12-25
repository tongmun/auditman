package auditman

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	serviceError "github.com/tangine/tangstd/go/pkg/errors"
)

type webRuntime struct {
	mode   string
	ready  *atomic.Bool
	stop   context.CancelFunc
	done   chan struct{}
	path   string
	config *logConfig
}

var current atomic.Pointer[webRuntime]

func Open(c tm.Context, _ tm.Backing) error {
	s, e := openAudit()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(tm.GoContext(c))
	base := s.monitor.base
	mode := "synthetic"
	switch {
	case base.Bootstrap:
		mode = "bootstrap"
	case base.live():
		mode = "live"
	}
	w := &webRuntime{stop: cancel, done: make(chan struct{}), path: s.monitor.path, config: base.LogMan, mode: mode, ready: &s.probeOpen}
	if !current.CompareAndSwap(nil, w) {
		cancel()
		return errState
	}
	go func() { defer close(w.done); s.listen(ctx) }()
	return nil
}
func Close(_ tm.Context, _ tm.Backing) error {
	w := current.Swap(nil)
	if w != nil {
		w.stop()
		<-w.done
	}
	return nil
}

// 통문은 경로별로 RoleMan 승인을 확인한다. 내부망에서는 통문 파드만 이 포트에 접근한다.
func admit(c tm.Context, b tm.Backing) (url.Values, error) {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	denied := serviceError.New(403, "forbidden", "통문 경유 요청이 필요합니다")
	if gc == nil {
		return nil, denied
	}
	gc.Header("Cache-Control", "no-store")
	r := gc.Request
	email, e := tm.Arg[string](c, b, "email")
	trace, t := tm.Arg[string](c, b, "trace")
	if r.Method != http.MethodGet || r.ContentLength != 0 || e != nil || t != nil || email == "" || !opaqueID.MatchString(trace) || !slices.Equal(r.Header.Values("X-Tongmun-Email"), []string{email}) || !slices.Equal(r.Header.Values("X-Tongmun-Trace-Id"), []string{trace}) {
		return nil, denied
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, denied
	}
	return q, nil
}
func CommandSet(c tm.Context, b tm.Backing) error {
	q, err := admit(c, b)
	if err != nil {
		return err
	}
	if len(q) != 0 {
		return serviceError.New(400, "invalid", "목록은 인자를 받지 않습니다")
	}
	if err = b.Set(c, "service", "auditman"); err != nil {
		return err
	}
	return b.Set(c, "commands", []map[string]any{{"operationId": "ReadStatus", "path": "/api/auditman/commands/status", "parameters": []string{"service"}, "output": map[string]string{"service": "string", "observed_at": "datetime", "count": "integer", "last": "datetime?", "gap": "boolean"}}})
}
func ReadStatus(c tm.Context, b tm.Backing) error {
	q, err := admit(c, b)
	if err != nil {
		return err
	}
	name, err := tm.Arg[string](c, b, "service")
	if err != nil || len(q) != 1 || !slices.Equal(q["service"], []string{name}) {
		return serviceError.New(400, "invalid", "서비스 하나를 지정하세요")
	}
	w := current.Load()
	if w == nil || w.config == nil || !slices.Contains(w.config.Services, name) {
		return serviceError.New(403, "forbidden", "허용한 서비스만 조회할 수 있습니다")
	}
	// 원자적으로 교체된 상태 파일만 읽는다. 수신 중인 자료와 내부 참조는 공개하지 않는다.
	raw, err := os.ReadFile(w.path)
	var state struct {
		Live bool                  `json:"live"`
		Logs map[string]logSummary `json:"logs"`
		Gaps map[string]time.Time  `json:"gaps"`
	}
	if err != nil || json.Unmarshal(raw, &state) != nil || !state.Live || state.Gaps == nil {
		return serviceError.New(503, "unavailable", "감사 상태를 확인할 수 없습니다")
	}
	summary := state.Logs[name]
	now := time.Now()
	_, gap := state.Gaps[cell("auditman", "logman")]
	var last *string
	if summary.Count > 0 {
		v := stamp(summary.Last)
		last = &v
	}
	for k, v := range map[string]any{"service": name, "observed-at": stamp(now), "count": int64(summary.Count), "last": last, "gap": gap || last == nil || now.Sub(summary.Last) > time.Minute} {
		if err := b.Set(c, k, v); err != nil {
			return err
		}
	}
	return nil
}
