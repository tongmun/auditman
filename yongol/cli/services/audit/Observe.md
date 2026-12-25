# 합성 관측 판정

합성 관측 한 건을 [관측 정책](../policy/Observation.md)으로 판정한다. MsgMan에 연결하지 않고 저장하지 않는다.

`judgment`는 다음 가운데 하나다.

- `alive`: 수집기가 살아 있다는 신호
- `explained`: 버전별 기준이나 승인한 배포로 설명되는 활동
- `unexplained`: 설명되지 않는 활동
- `unversioned`: 기준 또는 대조 자료를 확인할 수 없는 활동
- `skipped`: 서비스에서 저장형 XSS 감사를 꺼서 검사하지 않은 관측
- `untrusted`: 그 서비스의 관측을 맡기지 않은 발행자
- `malformed`: 관측의 계약을 어긴 메시지

## tangdown:주제

- 이 문서는 `audit` 의 `Observe` 이다

## tangdown:참조

- `감사` 는 `consumer/pkg/auditman` 에서 참조한다
- `응답` 은 `tangstd/response` 에서 참조한다

## tangdown:업무

- `Observe` 를 한다면
  1. {input: 맥락["request"]["input"]} 로 `감사`.`Observe` 해서 {judgment: 맥락["judgment"]} 에 쓴다
  2. {judgment: 맥락["judgment"]} 로 `응답`.`JSON` 한다
