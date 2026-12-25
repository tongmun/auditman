package auditman

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// baseline은 운영자가 적은 감시 대상과 설명의 근거다. 관측에서 온 값은 여기에 더하지 않는다.
type baseline struct {
	Bootstrap bool         `yaml:"bootstrap_only"`
	LogMan    *logConfig   `yaml:"logman"`
	Audit     *auditConfig `yaml:"msgman_audit"`
	Services  []service    `yaml:"services"`
	Approvals []approval   `yaml:"approvals"`
}

// service는 감시할 서비스 하나다. Publishers에 적은 출처마다 공백을 따로 잰다.
type service struct {
	BaselinePath     string `yaml:"baseline_path"`
	BaselineSHA256   string `yaml:"baseline_sha256"`
	StoredXSSEnabled bool   `yaml:"stored_xss_enabled"`
	readFixture      func(string) ([]byte, error)
	Name             string            `yaml:"name"`
	Publishers       map[string]string `yaml:"publishers"` // 출처 → 토문 인스턴스
	Silence          time.Duration     `yaml:"silence"`    // 허용하는 무수신 시간
	// Versions는 버전 → 런타임 행동 → 허용한 대상이다.
	Versions map[string]map[string][]string `yaml:"versions"`
}

// approval은 승인한 배포의 활동 하나다.
type approval struct {
	Service string    `yaml:"service"`
	Version string    `yaml:"version"`
	Target  string    `yaml:"target"`
	Action  string    `yaml:"action"`
	Object  string    `yaml:"object"`
	Actor   string    `yaml:"actor"`
	From    time.Time `yaml:"from"`
	Until   time.Time `yaml:"until"`
}

var errBaseline = errors.New("AUDITMAN_BASELINE의 기준 파일을 읽지 못했습니다")

func readBaseline(path string) (*baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errBaseline
	}
	return parseBaseline(data)
}

func parseBaseline(data []byte) (*baseline, error) {
	var b baseline
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&b); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%w: YAML 형식이나 항목 이름이 다릅니다", errBaseline)
	}
	// 빈 설정 블록이나 null이 지정 보고를 전역 보고로 바꾸지 않게 한다.
	var fields map[string]yaml.Node
	if yaml.Unmarshal(data, &fields) != nil {
		return nil, errBaseline
	}
	if b.Bootstrap {
		if len(fields) != 1 {
			return nil, errBaseline
		}
		return &b, nil
	}
	if _, ok := fields["msgman_audit"]; ok && (b.Audit == nil || !b.Audit.valid()) {
		return nil, errBaseline
	}
	if _, ok := fields["logman"]; ok && (!b.live() || b.LogMan == nil || !b.LogMan.valid()) {
		return nil, errBaseline
	}
	if len(b.Services) == 0 {
		return nil, fmt.Errorf("%w: 감시할 서비스가 없습니다", errBaseline)
	}
	seen := map[string]bool{}
	for i, s := range b.Services {
		if !s.valid() || seen[s.Name] || b.live() && s.StoredXSSEnabled {
			return nil, fmt.Errorf("%w: services의 %d번째가 올바르지 않습니다", errBaseline, i+1)
		}
		seen[s.Name] = true
	}
	for i, a := range b.Approvals {
		if !a.valid() || !seen[a.Service] {
			return nil, fmt.Errorf("%w: approvals의 %d번째가 올바르지 않습니다", errBaseline, i+1)
		}
	}
	return &b, nil
}

func (s service) valid() bool {
	if !identifier(s.Name) || s.Silence < time.Second || len(s.Publishers) == 0 {
		return false
	}
	for source, publisher := range s.Publishers {
		if actions[source] == nil || publisher == "" {
			return false
		}
	}
	for version, allowed := range s.Versions {
		if !identifier(version) {
			return false
		}
		for action, objects := range allowed {
			// 배포는 버전의 기준으로 허용하지 않는다. 승인으로만 설명한다.
			if !slices.Contains(actions[sourceRuntime], action) || !identifier(objects...) {
				return false
			}
		}
	}
	return true
}

func (a approval) valid() bool {
	known := slices.Contains(actions[sourceRuntime], a.Action) || slices.Contains(actions[sourceKubernetes], a.Action) || slices.Contains(actions[sourceIntegrity], a.Action)
	return known && identifier(a.Service, a.Version, a.Target, a.Actor) && validObject(a.Action, a.Object) &&
		!a.From.IsZero() && a.From.Before(a.Until)
}

// service는 이름이 같은 서비스를 찾는다. 없으면 빈 값이다.
func (b *baseline) service(name string) service {
	for _, s := range b.Services {
		if s.Name == name {
			return s
		}
	}
	return service{}
}

// registered는 어느 서비스든 관측을 맡은 발행자인지 본다.
func (b *baseline) registered(publisher string) bool {
	for _, s := range b.Services {
		for _, p := range s.Publishers {
			if p == publisher {
				return true
			}
		}
	}
	return false
}
