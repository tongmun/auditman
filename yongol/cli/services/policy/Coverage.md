# 감시 공백

서비스와 출처(런타임, Kubernetes 감사)마다 따로 판정한다. 한 출처의 관측으로 다른 출처의 공백을 메우지 않는다.

- `coverage.silent`: 마지막 관측부터 지난 시간이 허용한 무수신 시간을 넘었는지. 거짓도 반드시 적는다
- `coverage.open`: 이미 보고한 공백이 열려 있는지. 거짓도 반드시 적는다

`Recovered`는 관측이 다시 들어온 것만 뜻한다. 공백 동안 아무 일이 없었다는 뜻이 아니다.

## tangdown:주제

- 이 문서는 `policy` 의 `Coverage` 이다

## tangdown:참조

- `비교` 는 `tangstd/expression` 에서 참조한다

## tangdown:규칙

- `수신 미확인` 은 {value: 맥락["coverage"]["silent"], target: false} 를 기준으로 하는 `비교`.`NotEquals` 쓰는 규칙이다
- `공백 열림` 은 {value: 맥락["coverage"]["open"]} 을 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `등록 확인` 은 {value: 맥락["readiness"]["registered"]} 을 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `실측 미확인` 은 {value: 맥락["readiness"]["evidence"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `업무 미확인` 은 {value: 맥락["readiness"]["activity"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `공백 의심` 은 {value: 맥락["readiness"]["clear"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `저장 미확인` 은 {value: 맥락["readiness"]["stored"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다

## tangdown:사안

- `Ready` 의 경우에
  1. `등록 확인` 은 일반 규칙이다
  2. `실측 미확인` 은 예외 규칙이다
  3. `업무 미확인` 은 예외 규칙이다
  4. `공백 의심` 은 예외 규칙이다
  5. `저장 미확인` 은 예외 규칙이다
  6. `실측 미확인` 이면 `등록 확인` 무효다
  7. `업무 미확인` 이면 `등록 확인` 무효다
  8. `공백 의심` 이면 `등록 확인` 무효다
  9. `저장 미확인` 이면 `등록 확인` 무효다

- `Gap` 의 경우에
  1. `수신 미확인` 은 일반 규칙이다
  2. `공백 열림` 은 예외 규칙이다
  3. `공백 열림` 이면 `수신 미확인` 무효다
- `Recovered` 의 경우에
  1. `공백 열림` 은 일반 규칙이다
  2. `수신 미확인` 은 예외 규칙이다
  3. `수신 미확인` 이면 `공백 열림` 무효다
