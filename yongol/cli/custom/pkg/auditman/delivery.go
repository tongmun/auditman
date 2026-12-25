package auditman

import "auditman/internal/tangdown/cli/services/policy"

// deliveryFacts는 메시지 한 건과 수신자 한 명에 대해 독립적으로 모은 사실이다. 판정은 Delivery 정책이 한다.
type deliveryFacts struct {
	accepted      bool // 발행자 측 접수 응답의 증거
	expectedKnown bool // 독립 승인된 발행 당시 기대 수신자 목록의 확정
	expected      bool // 이 대상이 목록에 포함
	received      bool // 수신자 원장의 인수
	revoked       bool // 인수 시점 철회 또는 미수신 철회
	observed      bool // 증거 수집 정상
	brokerDown    bool // 독립 관측에서 MsgMan 장애
	expired       bool // 기한 지남
	peerReceived  bool // 다른 기대 대상이 인수
	required      bool // 최소 한 명 인수 필수
}

// classifyDelivery는 성립한 사안의 고정 코드를 돌려준다. 정책이 실패하면 코드 없이 오류를 돌려준다.
func classifyDelivery(f deliveryFacts) (string, error) {
	facts := map[string]any{
		"accepted":      f.accepted,
		"expectedKnown": f.expectedKnown,
		"expected":      f.expected,
		"received":      f.received,
		"revoked":       f.revoked,
		"observed":      f.observed,
		"brokerDown":    f.brokerDown,
		"expired":       f.expired,
		"peerReceived":  f.peerReceived,
		"required":      f.required,
	}
	for _, c := range deliveryCases {
		held, err := holds(c.check, "delivery", facts)
		if err != nil {
			return "", err
		}
		if held {
			return c.code, nil
		}
	}
	return "", errPolicy
}

var deliveryCases = []struct {
	check verdict
	code  string
}{
	{policy.CheckingDeliveryUnauthorized, "unauthorized"},
	{policy.CheckingDeliveryUnknown, "unknown"},
	{policy.CheckingDeliveryReceived, "received"},
	{policy.CheckingDeliveryRevoked, "revoked"},
	{policy.CheckingDeliveryUnassigned, "unassigned"},
	{policy.CheckingDeliveryUnsubscribed, "unsubscribed"},
	{policy.CheckingDeliveryGap, "gap"},
	{policy.CheckingDeliveryOutage, "outage"},
	{policy.CheckingDeliveryDelay, "delay"},
	{policy.CheckingDeliverySelectiveMissing, "selective_missing"},
	{policy.CheckingDeliveryMissing, "missing"},
}
