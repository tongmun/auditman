package auditman

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"reflect"
	"regexp"
	"strings"
)

const releaseFormat = "yongol-audit/v1"

// releaseBaseline은 용골이 배포본과 함께 낸 신뢰 기준이다. nil인 항목은 미확정이고 빈 배열은 허용한 것이 없다는 뜻이다.
type releaseBaseline struct {
	Format      string            `json:"format"`
	Service     string            `json:"service"`
	Version     string            `json:"version"`
	Files       []releaseFile     `json:"files"`
	Database    []releaseDatabase `json:"database"`
	UserInput   []releaseInput    `json:"user_input"` // 부분 목록
	Egress      []string          `json:"egress"`
	Writable    []string          `json:"writable"`
	Processes   []string          `json:"processes"`
	Security    *releaseSecurity  `json:"security"`
	ImageDigest *string           `json:"image_digest"`
	AdminRoles  []string          `json:"admin_roles"`

	hashes map[string]string // 배포 루트 상대 경로 → SHA-256
}

type releaseFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type releaseDatabase struct {
	Name   string         `json:"name"`
	Tables []releaseTable `json:"tables"`
}

type releaseTable struct {
	Schema  string          `json:"schema"`
	Name    string          `json:"name"`
	Columns []releaseColumn `json:"columns"`
}

type releaseColumn struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
}

type releaseInput struct {
	Database string `json:"database"`
	Schema   string `json:"schema"`
	Table    string `json:"table"`
	Column   string `json:"column"`
}

type releaseSecurity struct {
	RunAsNonRoot             bool `json:"run_as_non_root"`
	ReadOnlyRootFilesystem   bool `json:"read_only_root_filesystem"`
	AllowPrivilegeEscalation bool `json:"allow_privilege_escalation"`
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// loadBaseline은 따로 승인한 pin과 해시가 같고 계약을 모두 지킨 기준만 돌려준다. 아니면 nil이다.
func loadBaseline(path, pin, service, version string) *releaseBaseline {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != pin {
		return nil
	}
	b := new(releaseBaseline)
	if !decodeExact(data, b) || b.Format != releaseFormat ||
		service == "" || b.Service != service || version == "" || b.Version != version || !b.complete() {
		return nil
	}
	return b
}

// complete는 값의 형식과 중복을 확인하고 파일 색인을 만든다.
func (b *releaseBaseline) complete() bool {
	if len(b.Files) == 0 || (b.ImageDigest != nil && *b.ImageDigest == "") {
		return false
	}
	b.hashes = make(map[string]string, len(b.Files))
	for _, f := range b.Files {
		if !cleanPath(f.Path) || f.Path == "." || path.IsAbs(f.Path) || !sha256Pattern.MatchString(f.SHA256) || b.hashes[f.Path] != "" {
			return false
		}
		b.hashes[f.Path] = f.SHA256
	}
	databases := map[string]bool{}
	for _, d := range b.Database {
		if _, ok := indexTables(d.Tables); !ok || d.Name == "" || databases[d.Name] {
			return false
		}
		databases[d.Name] = true
	}
	for i, w := range b.Writable {
		if w == "" || !cleanPath(path.Clean(w)) {
			return false
		}
		b.Writable[i] = path.Clean(w)
	}
	return true
}

// cleanPath는 한 파일을 한 가지로만 적은 경로인지 본다.
func cleanPath(p string) bool {
	return p != "" && path.Clean(p) == p && p != ".." && !strings.HasPrefix(p, "../")
}

type tableName struct{ schema, name string }

// indexTables는 열의 순서를 뺀 표 구조를 만든다. 열 목록이 null인 표는 nil로 남긴다. 겹치거나 빈 이름이 있으면 거짓이다.
func indexTables(tables []releaseTable) (map[tableName]map[string]releaseColumn, bool) {
	index := make(map[tableName]map[string]releaseColumn, len(tables))
	for _, t := range tables {
		key := tableName{t.Schema, t.Name}
		if _, dup := index[key]; dup || t.Schema == "" || t.Name == "" {
			return nil, false
		}
		if t.Columns == nil {
			index[key] = nil
			continue
		}
		columns := make(map[string]releaseColumn, len(t.Columns))
		for _, c := range t.Columns {
			if _, dup := columns[c.Name]; dup || c.Name == "" || c.Type == "" {
				return nil, false
			}
			columns[c.Name] = c
		}
		index[key] = columns
	}
	return index, true
}

// decodeExact는 모든 키가 정확히 한 번씩 있는 JSON만 읽는다. null은 배열과 포인터에만 받는다.
func decodeExact(data []byte, out any) bool {
	return json.Valid(data) && exactShape(data, reflect.TypeOf(out).Elem()) && json.Unmarshal(data, out) == nil
}

func exactShape(raw []byte, t reflect.Type) bool {
	null := string(bytes.TrimSpace(raw)) == "null"
	switch t.Kind() {
	case reflect.Pointer:
		return null || exactShape(raw, t.Elem())
	case reflect.Slice:
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return false
		}
		for _, item := range items {
			if !exactShape(item, t.Elem()) {
				return false
			}
		}
		return true
	case reflect.Struct:
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			if name := t.Field(i).Tag.Get("json"); name != "" {
				fields[name] = t.Field(i).Type
			}
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		if open, err := dec.Token(); err != nil || open != json.Delim('{') {
			return false
		}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return false
			}
			name, _ := key.(string)
			field, ok := fields[name]
			var value json.RawMessage
			if !ok || dec.Decode(&value) != nil || !exactShape(value, field) {
				return false
			}
			delete(fields, name)
		}
		return len(fields) == 0
	}
	return !null
}
