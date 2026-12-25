package auditman

import (
	"html"
	"regexp"
	"slices"
	"strings"
)

// scanBudget은 본문 하나를 검사하는 동안 읽는 글자 수의 상한이다. 닫히지 않은 태그를 늘어놓은 본문이 검사를 멈추지 못하게 한다.
const scanBudget = 16 << 20

// bodyScan은 저장된 본문을 실행하지 않고 글자만 본다.
type bodyScan struct {
	markdown bool
	budget   int
}

// classifyBody는 실행 위험, 코드 예시, 안전 인코딩을 가른다. 본문은 어디에도 남기지 않는다.
func classifyBody(format, body string) integrityFacts {
	if format == "text" {
		return matched("text_rendered")
	}
	s := &bodyScan{markdown: format == "markdown", budget: scanBudget}
	f := matched("static_text")
	if s.active(body) {
		f = tampered("active_content")
		if s.markdown {
			if outside, clear := withoutCode(body); clear && !s.active(outside) {
				f = matched("code_example")
			}
		}
	} else if s.active(html.UnescapeString(body)) {
		f = matched("encoded_text")
	}
	if s.budget < 0 && !f.immutable {
		return undefined("body_unresolved")
	}
	return f
}

// active는 실행될 수 있는 표기가 있는지 본다. 주석과 속성값 안의 태그도 따로 본다.
func (s *bodyScan) active(text string) bool {
	for i := 0; i+1 < len(text) && s.budget >= 0; i++ {
		if text[i] == '<' && letter(text[i+1]) && s.activeTag(text[i+1:]) {
			return true
		}
		if s.markdown && (text[i] == '<' || text[i] == ']' && (text[i+1] == '(' || text[i+1] == ':')) {
			rest := text[i+1:]
			link := strings.TrimLeft(rest, "(: \t\r\n<>")
			s.budget -= len(rest) - len(link)
			link, _, _ = strings.Cut(link, "\n")
			s.budget -= len(link)
			if activeAddress(link) {
				return true
			}
		}
	}
	return false
}

var activeElements = []string{"script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "meta"}

var addressAttributes = []string{"href", "src", "action", "formaction", "data", "poster", "background", "to", "from", "by", "values"}

// activeTag는 태그 이름부터 시작하는 글자에서 요소와 속성을 본다. 닫히지 않은 태그는 끝까지 읽는다.
func (s *bodyScan) activeTag(text string) bool {
	i := until(text, 0, " \t\n\f\r/>")
	defer func() { s.budget -= i + 1 }()
	if slices.Contains(activeElements, localName(text[:i])) {
		return true
	}
	for {
		for i < len(text) && strings.IndexByte(" \t\n\f\r/", text[i]) >= 0 {
			i++
		}
		if i >= len(text) || text[i] == '>' {
			return false
		}
		start := i
		i = until(text, i+1, " \t\n\f\r/>=")
		name, value := localName(text[start:i]), ""
		next := skipSpace(text, i)
		if next < len(text) && text[next] == '=' {
			i = skipSpace(text, next+1)
			if i < len(text) && (text[i] == '"' || text[i] == '\'') {
				end := until(text, i+1, text[i:i+1])
				value, i = text[i+1:end], min(end+1, len(text))
			} else {
				end := until(text, i, " \t\n\f\r>")
				value, i = text[i:end], end
			}
		}
		if (strings.HasPrefix(name, "on") && len(name) > 2) || name == "srcdoc" {
			return true
		}
		if slices.Contains(addressAttributes, name) && slices.ContainsFunc(strings.Split(html.UnescapeString(value), ";"), activeAddress) {
			return true
		}
	}
}

func letter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

func until(text string, from int, stops string) int {
	if i := strings.IndexAny(text[from:], stops); i >= 0 {
		return from + i
	}
	return len(text)
}

func skipSpace(text string, i int) int {
	for i < len(text) && strings.IndexByte(" \t\n\f\r", text[i]) >= 0 {
		i++
	}
	return i
}

// localName은 xlink:href의 href처럼 접두사를 뺀 이름이다.
func localName(name string) string {
	return strings.ToLower(name[strings.LastIndexByte(name, ':')+1:])
}

var rasterData = regexp.MustCompile(`^data:image/(png|jpeg|gif|webp|avif)([;,]|$)`)

// activeAddress는 브라우저가 무시하는 글자를 빼고 실행되는 주소인지 본다.
func activeAddress(address string) bool {
	address = strings.ToLower(strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f || r == '\\' {
			return -1
		}
		return r
	}, html.UnescapeString(address)))
	return strings.HasPrefix(address, "javascript:") || strings.HasPrefix(address, "vbscript:") ||
		strings.HasPrefix(address, "data:") && !rasterData.MatchString(address)
}

var (
	fenceOpen  = regexp.MustCompile("^(?:(`{3,})[^`]*|(~{3,}).*)$")
	tickRun    = regexp.MustCompile("`+")
	codeUnsure = regexp.MustCompile("`|~~~|<[A-Za-z/!?]")
)

// withoutCode는 Markdown에서 코드를 뺀 나머지를 돌려준다. 코드의 경계를 확신할 수 없으면 거짓이다.
// 줄 맨 앞에서 열고 닫은 코드 블록과 한 줄 안에서 짝이 맞는 코드만 인정한다.
func withoutCode(body string) (string, bool) {
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(body), "\n")
	var out strings.Builder
	for i := 0; i < len(lines); i++ {
		open := fenceOpen.FindStringSubmatch(lines[i])
		if open == nil {
			out.WriteString(withoutSpans(lines[i]) + "\n")
			continue
		}
		fence := open[1] + open[2]
		for i++; i < len(lines) && !closesFence(lines[i], fence); i++ {
		}
		if i == len(lines) {
			return "", false
		}
		out.WriteString("\n")
	}
	return out.String(), !codeUnsure.MatchString(out.String())
}

func closesFence(line, fence string) bool {
	text := strings.TrimLeft(line, " ")
	if len(line)-len(text) > 3 {
		return false
	}
	text = strings.TrimRight(text, " \t")
	return len(text) >= len(fence) && strings.Trim(text, fence[:1]) == ""
}

// withoutSpans는 짝이 맞는 코드를 뺀다. 표의 칸과 이스케이프는 경계를 바꾸므로 그대로 둔다.
func withoutSpans(line string) string {
	if strings.ContainsAny(line, "|\\") {
		return line
	}
	runs := tickRun.FindAllStringIndex(line, -1)
	var out strings.Builder
	at := 0
	for i := 0; i < len(runs); i++ {
		for j := i + 1; j < len(runs); j++ {
			if runs[j][1]-runs[j][0] == runs[i][1]-runs[i][0] {
				out.WriteString(line[at:runs[i][0]] + " ")
				at, i = runs[j][1], j
				break
			}
		}
	}
	return out.String() + line[at:]
}
