# 관측 받기

MsgMan에서 `audit.observed`를 계속 받아 [관측 정책](../policy/Observation.md)과 [감시 공백 정책](../policy/Coverage.md)으로 판정하고 `audit.incident`로 보고한다. 관찰과 보고만 한다.

첫 설치의 `bootstrap_only: true`는 별도 사전 점검이다. 실측 감사 없이 등록과 저장을 확인하며 `verify-bootstrap`의 지정 점검 요청에만 `preflight`로 회신한다. 일반 관측을 인수하거나 실측 준비 완료를 알리지 않는다.

필수 감사 범위를 유지하려고 MsgMan에 등록할 때마다 `subscription_rules`에 빈 배열을 보낸다. 해당 인스턴스의 선택 조건만 해제하며, 주제 권한과 지정 수신자 제한은 유지한다.

실관측에서 [LogMan 수신](../../../../README.md#다른-파드-관측과-logman-수신)을 설정하면 별도 mTLS 스트림에서 서비스별 비식별 요약만 상태 파일에 남긴다. 스트림의 공백과 복구는 기존 감시 공백 정책으로 보고한다. 이 자료는 센서 활동이나 독립 인수 증거로 쓰지 않는다.

`msgman_audit`를 지정하면 [전달 감사 정책](../policy/Delivery.md)으로 독립 증거를 대조하고 MsgMan 접속 전에도 긴급 인계를 기록한다. [합성 증거 계약](../../../../README.md#합성-증거-파일)에 따라 지정 운영자의 인수와 해결을 따로 확인한다.

## tangdown:주제

- 이 문서는 `audit` 의 `Serve` 이다

## tangdown:참조

- `감사` 는 `consumer/pkg/auditman` 에서 참조한다

- `서버` 는 `yongol/serve` 에서 참조한다

## tangdown:업무

- `Serve` 를 한다면
  1. `감사`.`Open` 한다
  2. `서버`.`Run` 한다
  3. `감사`.`Close` 한다
