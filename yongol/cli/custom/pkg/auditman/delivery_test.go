package auditman

import "testing"

// 코드마다 성립하는 경우와, 사실 하나가 바뀌어 옆 코드로 넘어가는 경계를 본다.
func TestClassifyDelivery(t *testing.T) {
	// 접수되고 기대한 대상이 기한까지 인수하지 않았고, 수집과 MsgMan은 정상이다.
	base := deliveryFacts{accepted: true, expectedKnown: true, expected: true, observed: true, expired: true}
	for _, tt := range []struct {
		name   string
		change func(*deliveryFacts)
		want   string
	}{
		{"철회 뒤 인수", func(f *deliveryFacts) { f.received, f.revoked = true, true }, "unauthorized"},
		{"확정 목록 밖 인수", func(f *deliveryFacts) { f.received, f.expected = true, false }, "unauthorized"},
		{"목록 밖이고 철회된 인수", func(f *deliveryFacts) { f.received, f.expected, f.revoked = true, false, true }, "unauthorized"},
		{"접수 증거 없는 철회 뒤 인수", func(f *deliveryFacts) { f.received, f.revoked, f.accepted = true, true, false }, "unauthorized"},
		{"접수 증거 없는 목록 밖 인수", func(f *deliveryFacts) { f.received, f.expected, f.accepted = true, false, false }, "unauthorized"},
		{"목록 미확정이어도 철회 뒤 인수", func(f *deliveryFacts) { f.received, f.revoked, f.expectedKnown = true, true, false }, "unauthorized"},

		{"목록 미확정의 목록 밖 인수", func(f *deliveryFacts) { f.received, f.expected, f.expectedKnown = true, false, false }, "unknown"},
		{"접수 증거 없는 인수", func(f *deliveryFacts) { f.received, f.accepted = true, false }, "unknown"},
		{"접수 증거 없음", func(f *deliveryFacts) { f.accepted = false }, "unknown"},
		{"목록 미확정", func(f *deliveryFacts) { f.expectedKnown = false }, "unknown"},
		{"둘 다 없음", func(f *deliveryFacts) { *f = deliveryFacts{} }, "unknown"},
		{"접수 증거 없는 미인수 철회", func(f *deliveryFacts) { f.revoked, f.accepted = true, false }, "unknown"},

		{"허용된 인수", func(f *deliveryFacts) { f.received = true }, "received"},
		{"수집 공백과 장애 중에도 확인된 인수", func(f *deliveryFacts) { f.received, f.observed, f.brokerDown = true, false, true }, "received"},

		{"미인수 철회", func(f *deliveryFacts) { f.revoked = true }, "revoked"},
		{"목록 밖 필수의 미인수 철회", func(f *deliveryFacts) { f.revoked, f.expected, f.required = true, false, true }, "revoked"},

		{"필수인데 목록 밖", func(f *deliveryFacts) { f.expected, f.required = false, true }, "unassigned"},
		{"수집 공백에도 필수인데 목록 밖", func(f *deliveryFacts) { f.expected, f.required, f.observed = false, true, false }, "unassigned"},
		{"필수 아니고 목록 밖", func(f *deliveryFacts) { f.expected = false }, "unsubscribed"},

		{"수집 공백", func(f *deliveryFacts) { f.observed = false }, "gap"},
		{"장애보다 수집 공백", func(f *deliveryFacts) { f.observed, f.brokerDown, f.expired = false, true, false }, "gap"},
		{"장애", func(f *deliveryFacts) { f.brokerDown = true }, "outage"},
		{"기한 전이어도 장애", func(f *deliveryFacts) { f.brokerDown, f.expired = true, false }, "outage"},
		{"기한 전", func(f *deliveryFacts) { f.expired = false }, "delay"},
		{"다른 대상이 인수했어도 기한 전", func(f *deliveryFacts) { f.expired, f.peerReceived = false, true }, "delay"},
		{"이 대상만 미인수", func(f *deliveryFacts) { f.peerReceived = true }, "selective_missing"},
		{"미인수", func(f *deliveryFacts) {}, "missing"},
		{"필수여도 기대 대상의 미인수", func(f *deliveryFacts) { f.required = true }, "missing"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := base
			tt.change(&f)
			if got, err := classifyDelivery(f); err != nil || got != tt.want {
				t.Fatalf("판정 = %q, %v, 기대 = %q", got, err, tt.want)
			}
		})
	}
}

// 사실의 모든 조합(1,024개)에서 우선순위가 맞고, 사안이 정확히 하나만 성립한다.
func TestClassifyDeliveryAllCombinations(t *testing.T) {
	want := func(f deliveryFacts) string {
		switch {
		case f.received && (f.revoked || f.expectedKnown && !f.expected):
			return "unauthorized"
		case !f.accepted || !f.expectedKnown:
			return "unknown"
		case f.received:
			return "received"
		case f.revoked:
			return "revoked"
		case !f.expected && f.required:
			return "unassigned"
		case !f.expected:
			return "unsubscribed"
		case !f.observed:
			return "gap"
		case f.brokerDown:
			return "outage"
		case !f.expired:
			return "delay"
		case f.peerReceived:
			return "selective_missing"
		}
		return "missing"
	}
	seen := map[string]int{}
	for n := range 1 << 10 {
		bit := func(i int) bool { return n>>i&1 == 1 }
		f := deliveryFacts{
			accepted: bit(0), expectedKnown: bit(1), expected: bit(2), received: bit(3), revoked: bit(4),
			observed: bit(5), brokerDown: bit(6), expired: bit(7), peerReceived: bit(8), required: bit(9),
		}
		got, err := classifyDelivery(f)
		if err != nil || got != want(f) {
			t.Fatalf("%+v: 판정 = %q, %v, 기대 = %q", f, got, err, want(f))
		}
		seen[got]++

		facts := map[string]any{
			"accepted": f.accepted, "expectedKnown": f.expectedKnown, "expected": f.expected, "received": f.received, "revoked": f.revoked,
			"observed": f.observed, "brokerDown": f.brokerDown, "expired": f.expired, "peerReceived": f.peerReceived, "required": f.required,
		}
		for _, c := range deliveryCases {
			held, err := holds(c.check, "delivery", facts)
			if err != nil || held != (c.code == got) {
				t.Fatalf("%+v: %s 성립 = %v, %v, 판정 = %q", f, c.code, held, err, got)
			}
		}
	}
	if len(seen) != len(deliveryCases) {
		t.Fatalf("나온 코드 = %v", seen)
	}
}
