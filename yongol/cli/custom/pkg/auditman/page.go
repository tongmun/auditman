package auditman

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	serviceError "github.com/tangine/tangstd/go/pkg/errors"
	"github.com/tongmun/tongmun/go/pkg/ui"
)

//go:embed page.html
var pageSource string
var page = template.Must(template.New("audit").Parse(ui.Render(pageSource)))

type auditView struct {
	Mode, Detail, Probe string
	Ready               bool
}

// 준비 여부는 모드마다 따로 이름 붙인다. 초기 검증이나 합성의 준비를 상시 감사의 준비로 읽지 않게 한다.
var auditViews = map[string]auditView{
	"bootstrap": {Mode: "초기 검증 전용", Detail: "첫 설치 점검만 합니다. 상시 감사는 하지 않습니다.", Probe: "초기 검증 준비"},
	"live":      {Mode: "상시 감사", Detail: "실제 관측을 계속 받아 판정하는 방식입니다.", Probe: "상시 감사 준비"},
	"synthetic": {Mode: "합성 자료 전용", Detail: "시험용 합성 자료만 다룹니다. 실측이 아니며 실제 감사 상태를 나타내지 않습니다."},
}

// 통문이 넣은 로컬 표시와 요청 호스트가 같은 localhost 주소일 때만 연다.
func localRequest(r *http.Request) bool {
	port, ok := strings.CutPrefix(r.Host, "localhost:")
	n, err := strconv.ParseUint(port, 10, 16)
	if !ok || err != nil || n < 1024 || port != strconv.FormatUint(n, 10) {
		return false
	}
	want := []string{"http://" + r.Host}
	origins := r.Header.Values("Origin")
	return slices.Equal(r.Header.Values("X-Tongmun-Local-Origin"), want) && (len(origins) == 0 || slices.Equal(origins, want))
}

func renderAudit(view auditView) (string, string, error) {
	var buf strings.Builder
	if err := page.Execute(&buf, view); err != nil {
		return "", "", err
	}
	html := buf.String()
	_, rest, _ := strings.Cut(html, "<style>")
	css, _, _ := strings.Cut(rest, "</style>")
	sum := sha256.Sum256([]byte(css))
	return html, "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", nil
}

// AuditPage는 실행 방식과 TCP 준비 검사 상태만 보인다. 상태 파일과 감사 내역은 읽지 않는다.
func AuditPage(c tm.Context, b tm.Backing) error {
	if _, err := admit(c, b); err != nil {
		return err
	}
	// admit이 gin 요청의 존재를 확인했다.
	r := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context).Request
	local, err := tm.Arg[string](c, b, "local-origin")
	if err != nil || local != r.Header.Get("X-Tongmun-Local-Origin") || !localRequest(r) {
		return serviceError.New(403, "forbidden", "로컬 통문 경유 요청이 필요합니다")
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return serviceError.New(400, "invalid", "감사 현황은 인자를 받지 않습니다")
	}
	unavailable := serviceError.New(503, "unavailable", "감사 상태를 확인할 수 없습니다")
	w := current.Load()
	if w == nil || w.ready == nil {
		return unavailable
	}
	view, ok := auditViews[w.mode]
	if !ok {
		return unavailable
	}
	view.Ready = w.ready.Load()
	html, csp, err := renderAudit(view)
	if err != nil {
		return unavailable
	}
	if err = b.Set(c, "content", html); err != nil {
		return err
	}
	return b.Set(c, "policy", csp)
}
