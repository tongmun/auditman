package auditman

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("b", 64)
)

var releaseSample = `{"format":"yongol-audit/v1","service":"demo","version":"1.0.0",
"files":[{"path":"bin/demo","sha256":"` + hashA + `"},{"path":"data/seed.json","sha256":"` + hashA + `"}],
"database":[{"name":"main","tables":[{"schema":"public","name":"posts","columns":[{"name":"id","type":"bigint","nullable":false},{"name":"body","type":"text","nullable":true}]}]}],
"user_input":[{"database":"main","schema":"public","table":"posts","column":"body"}],
"egress":["db:5432"],"writable":["data/","/tmp"],"processes":["bin/demo"],
"security":{"run_as_non_root":true,"read_only_root_filesystem":true,"allow_privilege_escalation":false},
"image_digest":"sha256:one","admin_roles":["owner"]}`

func loadRelease(t *testing.T, text string) *releaseBaseline {
	t.Helper()
	file := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	return loadBaseline(file, hex.EncodeToString(sum[:]), "demo", "1.0.0")
}

func undefinedRelease(t *testing.T) *releaseBaseline {
	t.Helper()
	b := loadRelease(t, `{"format":"yongol-audit/v1","service":"demo","version":"1.0.0","files":[{"path":"bin/demo","sha256":"`+hashA+`"}],
"database":null,"user_input":null,"egress":null,"writable":null,"processes":null,"security":null,"image_digest":null,"admin_roles":null}`)
	if b == nil {
		t.Fatal("미확정 항목이 있는 기준을 읽지 못했다")
	}
	return b
}

func TestLoadReleaseBaseline(t *testing.T) {
	if loadRelease(t, releaseSample) == nil {
		t.Fatal("올바른 기준을 읽지 못했다")
	}
	undefinedRelease(t)
	for name, change := range map[string][2]string{
		"형식":      {"yongol-audit/v1", "yongol-audit/v2"},
		"서비스":     {`"service":"demo"`, `"service":"other"`},
		"버전":      {`"version":"1.0.0"`, `"version":"1.0.1"`},
		"빠진 키":    {`"egress":["db:5432"],`, ``},
		"모르는 키":   {`"egress":`, `"extra":1,"egress":`},
		"겹친 키":    {`"egress":`, `"egress":[],"egress":`},
		"대소문자":    {`"egress":`, `"Egress":`},
		"안쪽 빠진 키": {`,"nullable":true`, ``},
		"안쪽 null": {`"nullable":true`, `"nullable":null`},
		"상위 경로":   {`"bin/demo","sha256"`, `"../demo","sha256"`},
		"절대 경로":   {`"bin/demo","sha256"`, `"/bin/demo","sha256"`},
		"겹친 경로":   {`"data/seed.json"`, `"bin/demo"`},
		"해시":      {hashA, "abc"},
		"뒤에 붙은 값": {`"admin_roles":["owner"]}`, `"admin_roles":["owner"]} {}`},
	} {
		text := strings.Replace(releaseSample, change[0], change[1], 1)
		if text == releaseSample {
			t.Fatalf("%s: 시험 자료가 바뀌지 않았다", name)
		}
		if loadRelease(t, text) != nil {
			t.Errorf("%s: 어긋난 기준을 받았다", name)
		}
	}
	file := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(file, []byte(releaseSample), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pin := range []string{"", hashB} {
		if loadBaseline(file, pin, "demo", "1.0.0") != nil {
			t.Error("승인하지 않은 해시의 기준을 받았다")
		}
	}
	if loadBaseline(file+".none", hashA, "demo", "1.0.0") != nil {
		t.Error("없는 파일을 받았다")
	}
}

// 기준의 표나 열 목록이 null이면 그 부분만 미확정이다.
func TestUndefinedSchema(t *testing.T) {
	for _, c := range []struct{ tables, detail, want string }{
		{`null`, `{"tables":[]}`, "unversioned baseline_undefined"},
		{`[{"schema":"public","name":"posts","columns":null}]`, `{"tables":[{"schema":"public","name":"posts","columns":[]}]}`, "unversioned baseline_undefined"},
		{`[{"schema":"public","name":"posts","columns":null}]`, `{"tables":[]}`, "unexplained schema_mismatch"},
	} {
		b := loadRelease(t, `{"format":"yongol-audit/v1","service":"demo","version":"1.0.0","files":[{"path":"bin/demo","sha256":"`+hashA+`"}],
"database":[{"name":"main","tables":`+c.tables+`}],"user_input":null,"egress":null,"writable":null,"processes":null,"security":null,"image_digest":null,"admin_roles":null}`)
		if b == nil {
			t.Fatalf("%s: 미확정 표를 읽지 못했다", c.tables)
		}
		judged, reason := inspectIntegrity(b, "db_schema", "main", json.RawMessage(c.detail), false, false)
		if got := judged + " " + reason; got != c.want {
			t.Errorf("%s: %s, 기대 %s", c.tables, got, c.want)
		}
	}
}

func TestInspectIntegrity(t *testing.T) {
	full, partial := loadRelease(t, releaseSample), undefinedRelease(t)
	hash := func(h string) string { return `{"sha256":"` + h + `"}` }
	columns := `{"name":"body","type":"text","nullable":true},{"name":"id","type":"bigint","nullable":false}`
	tables := func(c string) string {
		return `{"tables":[{"schema":"public","name":"posts","columns":[` + c + `]}]}`
	}
	secure := func(root, image string) string {
		return `{"run_as_non_root":` + root + `,"read_only_root_filesystem":true,"allow_privilege_escalation":false,"image_digest":` + image + `}`
	}
	for _, c := range []struct {
		name           string
		base           *releaseBaseline
		action, target string
		detail         string
		approved       bool
		want           string
	}{
		{"배포본 일치", full, "file_check", "bin/demo", hash(hashA), false, "explained match"},
		{"배포본 변조", full, "file_change", "bin/demo", hash(hashB), false, "unexplained hash_mismatch"},
		{"승인이 변조를 가리지 못함", full, "file_change", "bin/demo", hash(hashB), true, "unexplained hash_mismatch"},
		{"가변 폴더 안의 불변 파일", full, "file_change", "data/seed.json", hash(hashB), true, "unexplained hash_mismatch"},
		{"해시 모름", full, "file_check", "bin/demo", `{"sha256":null}`, true, "unversioned hash_unknown"},
		{"가변 경로", full, "file_create", "data/new", `{"sha256":null}`, false, "explained writable_path"},
		{"이름만 비슷한 경로", full, "file_create", "data2/new", hash(hashB), false, "unexplained file_unlisted"},
		{"승인한 새 파일", full, "file_create", "data2/new", hash(hashB), true, "explained approved_work"},
		{"불변 파일 삭제", full, "file_delete", "bin/demo", `{}`, true, "unexplained immutable_deleted"},
		{"불변 폴더 삭제", full, "file_delete", "bin", `{}`, true, "unexplained immutable_deleted"},
		{"가변 파일 삭제", full, "file_delete", "/tmp/x", `{}`, false, "explained writable_path"},
		{"가변 경로 미확정", partial, "file_create", "x", hash(hashB), true, "unversioned baseline_undefined"},
		{"미확정이어도 변조는 이탈", partial, "file_check", "bin/demo", hash(hashB), false, "unexplained hash_mismatch"},

		{"대량 변경", full, "bulk_change", "/tmp", `{"files":900,"extensions_changed":0}`, false, "unexplained bulk_change"},
		{"확장자 변화", full, "bulk_change", "/tmp", `{"files":900,"extensions_changed":900}`, false, "unexplained bulk_extension_change"},
		{"승인한 대량 변경", full, "bulk_change", "/tmp", `{"files":900,"extensions_changed":900}`, true, "explained approved_work"},
		{"불변 파일이 든 승인 작업", full, "bulk_change", "data", `{"files":9,"extensions_changed":0}`, true, "unversioned immutable_scope"},
		{"불변 파일이 든 미승인 작업", full, "bulk_change", "data", `{"files":9,"extensions_changed":0}`, false, "unexplained bulk_change"},
		{"수량 모순", full, "bulk_change", "/tmp", `{"files":1,"extensions_changed":2}`, false, "malformed detail_invalid"},

		{"스키마 일치", full, "db_schema", "main", tables(columns), false, "explained match"},
		{"열 추가", full, "db_schema", "main", tables(columns + `,{"name":"x","type":"text","nullable":true}`), false, "unexplained schema_mismatch"},
		{"승인한 스키마 변경", full, "db_schema", "main", tables(`{"name":"id","type":"bigint","nullable":false}`), true, "explained approved_work"},
		{"표 삭제", full, "db_schema", "main", `{"tables":[]}`, false, "unexplained schema_mismatch"},
		{"모르는 데이터베이스", full, "db_schema", "other", `{"tables":[]}`, false, "unexplained database_unlisted"},
		{"표 목록 없음", full, "db_schema", "main", `{"tables":null}`, false, "malformed detail_invalid"},

		{"기준 관리자", full, "admin_role", "owner", `{"granted":true}`, false, "explained match"},
		{"새 관리자", full, "admin_role", "guest", `{"granted":true}`, false, "unexplained admin_mismatch"},
		{"관리자 해제", full, "admin_role", "owner", `{"granted":false}`, false, "unexplained admin_mismatch"},
		{"프로세스 일치", full, "process", "bin/demo", `{}`, false, "explained match"},
		{"프로세스 이탈", full, "process", "/tmp/demo", `{}`, false, "unexplained process_unlisted"},
		{"통신 일치", full, "egress", "db:5432", `{}`, false, "explained match"},
		{"통신 이탈", full, "egress", "db:5433", `{}`, false, "unexplained egress_unlisted"},
		{"승인한 통신", full, "egress", "db:5433", `{}`, true, "explained approved_work"},
		{"통신 미확정", partial, "egress", "db:5432", `{}`, true, "unversioned baseline_undefined"},
		{"가변 쓰기", full, "write", "/tmp/x", `{}`, false, "explained writable_path"},
		{"불변 쓰기", full, "write", "bin/demo", `{}`, true, "unexplained immutable_write"},
		{"쓰기 이탈", full, "write", "/etc/x", `{}`, false, "unexplained write_unlisted"},

		{"보안 일치", full, "security", "demo", secure("true", `"sha256:one"`), false, "explained match"},
		{"보안 이탈", full, "security", "demo", secure("false", `"sha256:one"`), false, "unexplained security_mismatch"},
		{"승인한 보안 변경", full, "security", "demo", secure("false", `"sha256:one"`), true, "explained approved_work"},
		{"이미지 불일치", full, "security", "demo", secure("true", `"sha256:two"`), true, "unexplained image_mismatch"},
		{"이미지 모름", full, "security", "demo", secure("true", `null`), true, "unversioned image_unknown"},
		{"보안 미확정", partial, "security", "demo", secure("true", `"sha256:one"`), true, "unversioned baseline_undefined"},

		{"기준 없음", nil, "process", "bin/demo", `{}`, true, "unversioned baseline_missing"},
		{"기준 없음·대량 변경", nil, "bulk_change", "data", `{"files":9,"extensions_changed":9}`, true, "unversioned baseline_missing"},
		{"기준이 없어도 계약 확인", nil, "process", "bin/demo", `{"argv":"x"}`, true, "malformed detail_invalid"},
		{"모르는 행동", full, "restart", "demo", `{}`, true, "malformed action_unknown"},
		{"정리되지 않은 경로", full, "file_check", "bin/../bin/demo", hash(hashA), false, "malformed target_invalid"},
		{"빈 대상", full, "egress", "", `{}`, false, "malformed target_invalid"},
		{"세부 관측 없음", full, "egress", "db:5432", ``, false, "malformed detail_invalid"},
	} {
		judged, reason := inspectIntegrity(c.base, c.action, c.target, json.RawMessage(c.detail), c.approved, false)
		if got := judged + " " + reason; got != c.want {
			t.Errorf("%s: %s, 기대 %s", c.name, got, c.want)
		}
	}
}

const storedTarget = "main.public.posts.body"

// 꺼져 있으면 형식이 틀린 본문도 알아차리지 못해야 한다. 본문을 읽지 않았다는 근거다.
func TestStoredDisabled(t *testing.T) {
	full := loadRelease(t, releaseSample)
	for _, b := range []*releaseBaseline{nil, full} {
		for _, detail := range []json.RawMessage{nil, json.RawMessage(`{`), json.RawMessage(`{"format":"html","body":"x"}`)} {
			if judged, reason := inspectIntegrity(b, "stored_xss", "", detail, true, false); judged != "skipped" || reason != "xss_disabled" {
				t.Errorf("꺼진 검사: %s %s", judged, reason)
			}
		}
	}
}

// 본문은 모두 아무 일도 하지 않는 합성 표기다.
func TestStoredBody(t *testing.T) {
	full := loadRelease(t, releaseSample)
	const empty = "<script></script>"
	for _, c := range []struct{ name, format, body, want string }{
		{"평범한 글", "html", "<p>1 < 2 & a <b>b</b></p>", "explained static_text"},
		{"안전한 링크", "html", `<a href="https://example.com/a;b">x</a><img src="data:image/png;base64,AA==">`, "explained static_text"},
		{"빈 스크립트", "html", empty, "unexplained active_content"},
		{"대소문자", "html", "<ScRiPt/>", "unexplained active_content"},
		{"이벤트 속성", "html", `<p title='a>b'/onnoop="">`, "unexplained active_content"},
		{"닫히지 않은 태그", "html", `<p onnoop=`, "unexplained active_content"},
		{"속성값 안의 태그", "html", `<p title="` + empty + `">`, "unexplained active_content"},
		{"실행되는 주소", "html", `<a href=" java&#10;script:void(0)">x</a>`, "unexplained active_content"},
		{"HTML 코드 요소", "html", "<code>" + empty + "</code>", "unexplained active_content"},
		{"인코딩", "html", "<code>&lt;script&gt;&lt;/script&gt;</code>", "explained encoded_text"},
		{"글자 그대로", "text", empty, "explained text_rendered"},
		{"코드 블록", "markdown", "예시\n\n```html\n" + empty + "\n```\n끝", "explained code_example"},
		{"한 줄 코드", "markdown", "예시 `" + empty + "` 끝", "explained code_example"},
		{"HTML 형식의 백틱", "html", "`" + empty + "`", "unexplained active_content"},
		{"코드 밖에도 있음", "markdown", "`" + empty + "`\n" + empty, "unexplained active_content"},
		{"닫히지 않은 코드 블록", "markdown", "```\n" + empty, "unexplained active_content"},
		{"앞줄과 짝지은 백틱", "markdown", "`a\n` " + empty + " `", "unexplained active_content"},
		{"HTML 안의 코드 블록", "markdown", "<div>\n```\n" + empty + "\n```\n</div>", "unexplained active_content"},
		{"들여 쓴 코드 블록 뒤", "markdown", "  ```\n```\n" + empty + "\n```\n", "unexplained active_content"},
		{"표의 칸", "markdown", "| ` | " + empty + " ` |", "unexplained active_content"},
		{"이스케이프한 백틱", "markdown", "\\`" + empty + "`", "unexplained active_content"},
		{"Markdown 링크", "markdown", `[x](javascript\:void(0))`, "unexplained active_content"},
		{"Markdown 참조", "markdown", "[x]\n\n[x]: javascript:void(0)", "unexplained active_content"},
		{"검사 한도", "html", strings.Repeat(`<a "`, 20000), "unversioned body_unresolved"},
		{"Markdown 검사 한도", "markdown", strings.Repeat(`<`, 100000), "unversioned body_unresolved"},
	} {
		detail, err := json.Marshal(map[string]string{"format": c.format, "body": c.body})
		if err != nil {
			t.Fatal(err)
		}
		judged, reason := inspectIntegrity(full, "stored_xss", storedTarget, detail, true, true)
		if got := judged + " " + reason; got != c.want {
			t.Errorf("%s: %s, 기대 %s", c.name, got, c.want)
		}
	}
	detail := json.RawMessage(`{"format":"html","body":"<script></script>"}`)
	for _, c := range []struct {
		base         *releaseBaseline
		target, want string
	}{
		{nil, storedTarget, "unversioned baseline_missing"},
		{undefinedRelease(t), storedTarget, "unversioned baseline_undefined"},
		{full, "main.public.posts.title", "unversioned input_unlisted"},
	} {
		judged, reason := inspectIntegrity(c.base, "stored_xss", c.target, detail, false, true)
		if got := judged + " " + reason; got != c.want {
			t.Errorf("%s: %s, 기대 %s", c.target, got, c.want)
		}
	}
	if judged, reason := inspectIntegrity(full, "stored_xss", storedTarget, json.RawMessage(`{"format":"pdf","body":""}`), false, true); judged != "malformed" || reason != "detail_invalid" {
		t.Errorf("모르는 형식: %s %s", judged, reason)
	}
}
