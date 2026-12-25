package auditman

import (
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"

	"auditman/internal/tangdown/cli/services/policy"
)

const judgedSkipped judgment = "skipped"

// integrityFacts는 기준과 대조한 사실이다. 판정은 Integrity 정책이 한다.
type integrityFacts struct {
	invalid   string // 어긴 계약
	gap       string // 확정하지 못한 까닭
	deviation string // 기준에서 벗어난 내용
	immutable bool   // 승인으로 설명할 수 없는 이탈
	match     string // 기준으로 설명한 까닭
}

func matched(reason string) integrityFacts   { return integrityFacts{match: reason} }
func undefined(reason string) integrityFacts { return integrityFacts{gap: reason} }
func deviated(reason string) integrityFacts  { return integrityFacts{deviation: reason} }
func tampered(reason string) integrityFacts {
	return integrityFacts{deviation: reason, immutable: true}
}

var badDetail = integrityFacts{invalid: "detail_invalid"}

// inspectIntegrity는 관측 한 건을 배포 기준과 대조한다. reason은 고정 코드이며 관측의 원문을 담지 않는다.
// 저장된 XSS 검사가 꺼져 있으면 target과 detail을 보지 않는다.
func inspectIntegrity(b *releaseBaseline, action, target string, detail json.RawMessage, approved, xssEnabled bool) (judgment, reason string) {
	enabled := action != "stored_xss" || xssEnabled
	var f integrityFacts
	if enabled {
		f = compareIntegrity(b, action, target, detail)
	}
	facts := map[string]any{
		"enabled":   enabled,
		"valid":     f.invalid == "",
		"known":     f.gap == "",
		"deviated":  f.deviation != "",
		"immutable": f.immutable,
		"approved":  approved,
	}
	explained := f.match
	if f.deviation != "" {
		explained = "approved_work"
	}
	for _, c := range []struct {
		check  verdict
		then   string
		reason string
	}{
		{policy.CheckingIntegritySkipped, string(judgedSkipped), "xss_disabled"},
		{policy.CheckingIntegrityMalformed, string(judgedMalformed), f.invalid},
		{policy.CheckingIntegrityUnexplained, string(judgedUnexplained), f.deviation},
		{policy.CheckingIntegrityUnversioned, string(judgedUnversioned), f.gap},
		{policy.CheckingIntegrityExplained, string(judgedExplained), explained},
	} {
		held, err := holds(c.check, "integrity", facts)
		if err != nil {
			break
		}
		if held {
			return c.then, c.reason
		}
	}
	return string(judgedUnversioned), "policy_failed"
}

// compareIntegrity는 계약을 먼저 확인하고, 기준이 없으면 대조하지 않는다.
func compareIntegrity(b *releaseBaseline, action, target string, detail json.RawMessage) integrityFacts {
	var compare func(*releaseBaseline, string, json.RawMessage) integrityFacts
	switch action {
	case "file_create", "file_change", "file_check":
		compare = compareFile
	case "file_delete":
		compare = compareDelete
	case "bulk_change":
		compare = compareBulk
	case "stored_xss":
		compare = compareStored
	case "db_schema":
		compare = compareSchema
	case "admin_role":
		compare = compareAdmin
	case "process":
		compare = func(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
			return compareListed(b.Processes, target, detail, "process_unlisted")
		}
	case "egress":
		compare = func(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
			return compareListed(b.Egress, target, detail, "egress_unlisted")
		}
	case "write":
		compare = compareWrite
	case "security":
		compare = compareSecurity
	default:
		return integrityFacts{invalid: "action_unknown"}
	}
	files := slices.Contains([]string{"file_create", "file_change", "file_check", "file_delete", "bulk_change", "write"}, action)
	if target == "" || (files && !cleanPath(target)) {
		return integrityFacts{invalid: "target_invalid"}
	}
	if b != nil {
		return compare(b, target, detail)
	}
	// 기준이 없어도 계약을 어긴 관측은 가려낸다.
	if f := compare(&releaseBaseline{}, target, detail); f.invalid != "" {
		return f
	}
	return undefined("baseline_missing")
}

func bare(detail json.RawMessage) bool { return decodeExact(detail, &struct{}{}) }

func compareFile(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	var d struct {
		SHA256 *string `json:"sha256"`
	}
	if !decodeExact(detail, &d) || (d.SHA256 != nil && !sha256Pattern.MatchString(*d.SHA256)) {
		return badDetail
	}
	want, listed := b.hashes[target]
	switch {
	case !listed:
		return b.mutable(target, "file_unlisted")
	case d.SHA256 == nil:
		return undefined("hash_unknown")
	case *d.SHA256 != want:
		return tampered("hash_mismatch")
	}
	return matched("match")
}

func compareDelete(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	if !bare(detail) {
		return badDetail
	}
	if b.holdsFiles(target) {
		return tampered("immutable_deleted")
	}
	return b.mutable(target, "file_unlisted")
}

func compareWrite(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	if !bare(detail) {
		return badDetail
	}
	if _, listed := b.hashes[target]; listed {
		return tampered("immutable_write")
	}
	return b.mutable(target, "write_unlisted")
}

// mutable은 배포본에 없는 경로가 가변 경로인지 본다.
func (b *releaseBaseline) mutable(target, reason string) integrityFacts {
	if b.Writable == nil {
		return undefined("baseline_undefined")
	}
	if slices.ContainsFunc(b.Writable, func(dir string) bool { return covers(dir, target) }) {
		return matched("writable_path")
	}
	return deviated(reason)
}

// holdsFiles는 경로 자신이나 그 아래에 배포본 파일이 있는지 본다.
func (b *releaseBaseline) holdsFiles(target string) bool {
	for file := range b.hashes {
		if target == "/" || covers(target, file) {
			return true
		}
	}
	return false
}

func covers(dir, target string) bool {
	switch dir {
	case target:
		return true
	case "/":
		return path.IsAbs(target)
	case ".":
		return !path.IsAbs(target)
	}
	return strings.HasPrefix(target, dir+"/")
}

// compareBulk는 랜섬웨어로 의심할 대량 변경을 본다. 가변 경로라는 까닭으로 설명하지 않는다.
func compareBulk(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	var d struct {
		Files      int `json:"files"`
		Extensions int `json:"extensions_changed"`
	}
	if !decodeExact(detail, &d) || d.Files < 1 || d.Extensions < 0 || d.Extensions > d.Files {
		return badDetail
	}
	f := deviated("bulk_change")
	if d.Extensions > 0 {
		f = deviated("bulk_extension_change")
	}
	if b.holdsFiles(target) {
		f.gap = "immutable_scope" // 승인한 작업이어도 불변 파일이 그대로인지는 따로 확인해야 한다.
	}
	return f
}

func compareSchema(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	var d struct {
		Tables []releaseTable `json:"tables"`
	}
	if !decodeExact(detail, &d) {
		return badDetail
	}
	seen, ok := indexTables(d.Tables)
	if !ok || d.Tables == nil || slices.ContainsFunc(d.Tables, func(t releaseTable) bool { return t.Columns == nil }) {
		return badDetail
	}
	if b.Database == nil {
		return undefined("baseline_undefined")
	}
	for _, db := range b.Database {
		if db.Name != target {
			continue
		}
		if db.Tables == nil {
			return undefined("baseline_undefined")
		}
		want, _ := indexTables(db.Tables)
		f := matched("match")
		if !maps.EqualFunc(want, seen, func(want, seen map[string]releaseColumn) bool {
			return want == nil || maps.Equal(want, seen)
		}) {
			f = deviated("schema_mismatch")
		}
		if slices.ContainsFunc(db.Tables, func(t releaseTable) bool { return t.Columns == nil }) {
			f.gap = "baseline_undefined"
		}
		return f
	}
	return deviated("database_unlisted")
}

func compareAdmin(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	var d struct {
		Granted bool `json:"granted"`
	}
	if !decodeExact(detail, &d) {
		return badDetail
	}
	if b.AdminRoles == nil {
		return undefined("baseline_undefined")
	}
	if slices.Contains(b.AdminRoles, target) != d.Granted {
		return deviated("admin_mismatch")
	}
	return matched("match")
}

func compareListed(allowed []string, target string, detail json.RawMessage, reason string) integrityFacts {
	if !bare(detail) {
		return badDetail
	}
	if allowed == nil {
		return undefined("baseline_undefined")
	}
	if !slices.Contains(allowed, target) {
		return deviated(reason)
	}
	return matched("match")
}

func compareSecurity(b *releaseBaseline, _ string, detail json.RawMessage) integrityFacts {
	var d struct {
		RunAsNonRoot             bool    `json:"run_as_non_root"`
		ReadOnlyRootFilesystem   bool    `json:"read_only_root_filesystem"`
		AllowPrivilegeEscalation bool    `json:"allow_privilege_escalation"`
		ImageDigest              *string `json:"image_digest"`
	}
	if !decodeExact(detail, &d) || (d.ImageDigest != nil && *d.ImageDigest == "") {
		return badDetail
	}
	f := matched("match")
	seen := releaseSecurity{d.RunAsNonRoot, d.ReadOnlyRootFilesystem, d.AllowPrivilegeEscalation}
	if b.Security != nil && seen != *b.Security {
		f = deviated("security_mismatch")
	}
	switch {
	case b.ImageDigest != nil && d.ImageDigest != nil && *b.ImageDigest != *d.ImageDigest:
		f = tampered("image_mismatch")
	case b.Security == nil || b.ImageDigest == nil:
		f.gap = "baseline_undefined"
	case d.ImageDigest == nil:
		f.gap = "image_unknown"
	}
	return f
}

func (b *releaseBaseline) includesInput(target string) bool {
	return slices.ContainsFunc(b.UserInput, func(i releaseInput) bool {
		return strings.Join([]string{i.Database, i.Schema, i.Table, i.Column}, ".") == target
	})
}

func compareStored(b *releaseBaseline, target string, detail json.RawMessage) integrityFacts {
	var d struct {
		Format string `json:"format"`
		Body   string `json:"body"`
	}
	if !decodeExact(detail, &d) || !slices.Contains([]string{"html", "markdown", "text"}, d.Format) {
		return badDetail
	}
	if b.UserInput == nil {
		return undefined("baseline_undefined")
	}
	if !b.includesInput(target) {
		return undefined("input_unlisted") // 부분 목록이라 사용자 입력이 아니라고도 볼 수 없다.
	}
	return classifyBody(d.Format, d.Body)
}
