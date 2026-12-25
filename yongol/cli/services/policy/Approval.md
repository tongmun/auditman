# 승인한 배포

관측한 활동이 운영자가 승인한 배포 한 건과 일치하는지 판정한다. 네 가지가 모두 일치해야 한다. 승인은 기준 파일에서만 읽으며 관측에서 받지 않는다.

- `approval.target`: 서비스, 버전, 파드나 워크로드, 바뀐 대상이 모두 같은지
- `approval.action`: 행동이 같은지
- `approval.actor`: 작업 주체가 같은지
- `approval.time`: 활동한 시각이 승인한 시간 안인지

## tangdown:주제

- 이 문서는 `policy` 의 `Approval` 이다

## tangdown:참조

- `비교` 는 `tangstd/expression` 에서 참조한다

## tangdown:규칙

- `대상 일치` 는 {value: 맥락["approval"]["target"]} 을 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `행동 불일치` 는 {value: 맥락["approval"]["action"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `주체 불일치` 는 {value: 맥락["approval"]["actor"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `시간 불일치` 는 {value: 맥락["approval"]["time"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다

## tangdown:사안

- `Approved` 의 경우에
  1. `대상 일치` 는 일반 규칙이다
  2. `행동 불일치` 는 예외 규칙이다
  3. `주체 불일치` 는 예외 규칙이다
  4. `시간 불일치` 는 예외 규칙이다
  5. `행동 불일치` 면 `대상 일치` 무효다
  6. `주체 불일치` 면 `대상 일치` 무효다
  7. `시간 불일치` 면 `대상 일치` 무효다
