package auditman

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
)

func TestReadStatus(t *testing.T) {
	const email = "one@example.org"
	trace := strings.Repeat("a", 32)
	path := filepath.Join(t.TempDir(), "state")
	current.Store(&webRuntime{path: path, config: &logConfig{Services: []string{"demo"}}})
	t.Cleanup(func() { current.Store(nil) })
	call := func(name string, duplicates bool) (map[string]any, error) {
		gc, _ := gin.CreateTestContext(httptest.NewRecorder())
		gc.Request = httptest.NewRequest("GET", "/api/auditman/commands/status?service="+name, nil)
		gc.Request.Header.Set("X-Tongmun-Email", email)
		gc.Request.Header.Set("X-Tongmun-Trace-Id", trace)
		if duplicates {
			gc.Request.Header.Add("X-Tongmun-Email", email)
		}
		c := struct {
			context.Context
			*tm.MapContext
		}{context.WithValue(context.Background(), gin.ContextKey, gc), tm.NewContext()}
		b := tm.Backing{tm.InSpec{Name: "email", Value: email}, tm.InSpec{Name: "trace", Value: trace}, tm.InSpec{Name: "service", Value: name}}
		for _, key := range []string{"service", "observed-at", "last", "count", "gap"} {
			b = append(b, tm.OutSpec{Name: key, Path: []string{key}})
		}
		if err := ReadStatus(c, b); err != nil {
			return nil, err
		}
		got := map[string]any{}
		for _, key := range []string{"service", "observed-at", "last", "count", "gap"} {
			got[key], _ = c.Get(key)
		}
		return got, nil
	}
	saved := state{Live: true, Gaps: map[string]time.Time{}, Logs: map[string]logSummary{}}
	put := func() {
		raw, _ := json.Marshal(saved)
		if err := writeSnapshot(path, raw); err != nil {
			t.Fatal(err)
		}
	}
	put()
	if _, err := call("other", false); err == nil {
		t.Fatal("허용하지 않은 서비스 조회")
	}
	if _, err := call("demo", true); err == nil {
		t.Fatal("중복 신원 허용")
	}
	got, err := call("demo", false)
	if err != nil || got["gap"] != true || got["count"] != int64(0) || got["last"] != (*string)(nil) {
		t.Fatal("미관측 집계", err)
	}
	saved.Logs["demo"] = logSummary{Count: 10, Last: time.Now(), Ref: "never-in-output"}
	put()
	got, err = call("demo", false)
	raw, _ := json.Marshal(got)
	if err != nil || got["gap"] != false || got["count"] != int64(10) || strings.Contains(string(raw), "never-in-output") {
		t.Fatal("비식별 집계 오류", err)
	}
	saved.Gaps[cell("auditman", "logman")] = time.Now()
	put()
	got, err = call("demo", false)
	if err != nil || got["gap"] != true || got["count"] != int64(10) {
		t.Fatal("공백 집계 오류", err)
	}
}
