package auditman

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	serviceError "github.com/tangine/tangstd/go/pkg/errors"
)

const (
	pageEmail = "one@example.org"
	pageHost  = "localhost:18080"
)

// callPage는 정상 요청을 change로 바꿔 부르고 본문, 정책, 거부 상태 코드를 돌려준다.
func callPage(t *testing.T, change func(*http.Request)) (string, string, int) {
	t.Helper()
	trace := strings.Repeat("a", 32)
	gc, _ := gin.CreateTestContext(httptest.NewRecorder())
	r := httptest.NewRequest("GET", "/auditman/", nil)
	r.Host = pageHost
	r.Header.Set("X-Tongmun-Email", pageEmail)
	r.Header.Set("X-Tongmun-Trace-Id", trace)
	r.Header.Set("X-Tongmun-Local-Origin", "http://"+pageHost)
	if change != nil {
		change(r)
	}
	gc.Request = r
	c := struct {
		context.Context
		*tm.MapContext
	}{context.WithValue(context.Background(), gin.ContextKey, gc), tm.NewContext()}
	b := tm.Backing{
		tm.InSpec{Name: "email", Value: pageEmail}, tm.InSpec{Name: "trace", Value: trace},
		tm.InSpec{Name: "local-origin", Value: r.Header.Get("X-Tongmun-Local-Origin")},
		tm.OutSpec{Name: "content", Path: []string{"content"}}, tm.OutSpec{Name: "policy", Path: []string{"policy"}},
	}
	err := AuditPage(c, b)
	content, _ := c.Get("content")
	policy, _ := c.Get("policy")
	html, _ := content.(string)
	csp, _ := policy.(string)
	if err == nil {
		return html, csp, 0
	}
	var refused *serviceError.ServiceError
	if !errors.As(err, &refused) {
		t.Fatalf("상태 코드 없는 오류: %v", err)
	}
	if html != "" || csp != "" {
		t.Fatal("거부한 요청에 화면 제공")
	}
	return "", "", refused.Status
}

func setPage(t *testing.T, mode string, ready bool) {
	t.Helper()
	flag := &atomic.Bool{}
	flag.Store(ready)
	current.Store(&webRuntime{path: "/never/in/output", config: &logConfig{Services: []string{"never-service"}}, mode: mode, ready: flag})
	t.Cleanup(func() { current.Store(nil) })
}

func TestAuditPageModes(t *testing.T) {
	for mode, view := range auditViews {
		for _, ready := range []bool{false, true} {
			setPage(t, mode, ready)
			html, csp, status := callPage(t, nil)
			if status != 0 {
				t.Fatalf("%s: 상태 %d", mode, status)
			}
			if mode == "synthetic" {
				if !strings.Contains(html, "대상 아님") || strings.Contains(html, "준비됨") {
					t.Fatal("합성 시험은 운영 준비 상태를 표시할 수 없습니다")
				}
				continue
			}
			label := `<em class="tm-error">준비 안 됨</em>`
			if ready {
				label = "<em>준비됨</em>"
			}
			for _, want := range []string{
				"<h1>감사 현황</h1>", `href="/auditman/"`, `<a class="brand" href="/"`,
				"<em>" + view.Mode + "</em>", view.Detail, "<b>" + view.Probe + "</b>", label,
				"감사 성공이나 이상 없음을 뜻하지 않습니다",
			} {
				if !strings.Contains(html, want) {
					t.Errorf("%s ready=%v: %q 없음", mode, ready, want)
				}
			}
			for other, v := range auditViews {
				if other != mode && (strings.Contains(html, "<em>"+v.Mode+"</em>") || strings.Contains(html, "<b>"+v.Probe+"</b>")) {
					t.Errorf("%s 화면에 %s 표시", mode, other)
				}
			}
			for _, secret := range []string{"/never/in/output", "never-service", pageEmail, "TONGMUN_", "<script"} {
				if strings.Contains(html, secret) {
					t.Errorf("%s: %q 노출", mode, secret)
				}
			}
			_, rest, _ := strings.Cut(html, "<style>")
			css, _, ok := strings.Cut(rest, "</style>")
			sum := sha256.Sum256([]byte(css))
			if !ok || strings.TrimSpace(css) == "" || !strings.Contains(csp, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || !strings.HasPrefix(csp, "default-src 'none';") {
				t.Errorf("%s: CSP 불일치", mode)
			}
		}
	}
	setPage(t, "synthetic", true)
	if html, _, _ := callPage(t, nil); !strings.Contains(html, "실측이 아니며") {
		t.Error("합성 모드에 실측 아님 표시 없음")
	}
}

func TestAuditPageRequest(t *testing.T) {
	setPage(t, "live", true)
	const marker, local = "X-Tongmun-Local-Origin", "http://" + pageHost
	host := func(h string) func(*http.Request) {
		return func(r *http.Request) {
			r.Host = h
			r.Header.Set(marker, "http://"+h)
		}
	}
	for name, tc := range map[string]struct {
		change func(*http.Request)
		want   int
	}{
		"같은 출처":      {func(r *http.Request) { r.Header.Set("Origin", local) }, 0},
		"최소 포트":      {host("localhost:1024"), 0},
		"최대 포트":      {host("localhost:65535"), 0},
		"다른 출처":      {func(r *http.Request) { r.Header.Set("Origin", "http://localhost:18081") }, 403},
		"null 출처":    {func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		"빈 출처":       {func(r *http.Request) { r.Header["Origin"] = []string{""} }, 403},
		"중복 출처":      {func(r *http.Request) { r.Header["Origin"] = []string{local, local} }, 403},
		"로컬 표시 없음":   {func(r *http.Request) { r.Header.Del(marker) }, 403},
		"중복 로컬 표시":   {func(r *http.Request) { r.Header.Add(marker, local) }, 403},
		"호스트 불일치":    {func(r *http.Request) { r.Host = "localhost:18081" }, 403},
		"HTTPS 표시":   {func(r *http.Request) { r.Header.Set(marker, "https://"+pageHost) }, 403},
		"낮은 포트":      {host("localhost:1023"), 403},
		"범위 밖 포트":    {host("localhost:65536"), 403},
		"앞자리 0":      {host("localhost:018080"), 403},
		"부호 포트":      {host("localhost:+18080"), 403},
		"포트 없음":      {host("localhost"), 403},
		"IP 호스트":     {host("127.0.0.1:18080"), 403},
		"외부 호스트":     {host("audit.example:18080"), 403},
		"쿼리":         {func(r *http.Request) { r.URL.RawQuery = "a=1" }, 400},
		"빈 쿼리":       {func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		"중복 신원":      {func(r *http.Request) { r.Header.Add("X-Tongmun-Email", pageEmail) }, 403},
		"추적 번호 불일치":  {func(r *http.Request) { r.Header.Set("X-Tongmun-Trace-Id", strings.Repeat("b", 32)) }, 403},
		"GET 아닌 메서드": {func(r *http.Request) { r.Method = http.MethodPost }, 403},
	} {
		if _, _, status := callPage(t, tc.change); status != tc.want {
			t.Errorf("%s: 상태 %d, 기대 %d", name, status, tc.want)
		}
	}
}

func TestAuditPageUnavailable(t *testing.T) {
	t.Cleanup(func() { current.Store(nil) })
	for name, w := range map[string]*webRuntime{
		"실행 전":     nil,
		"준비 상태 없음": {mode: "live"},
		"모드 없음":    {ready: &atomic.Bool{}},
		"모르는 모드":   {mode: "other", ready: &atomic.Bool{}},
	} {
		current.Store(w)
		if _, _, status := callPage(t, nil); status != 503 {
			t.Errorf("%s: 상태 %d", name, status)
		}
	}
}
