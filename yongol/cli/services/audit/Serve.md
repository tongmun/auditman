# 관측 받기

MsgMan에서 `audit.observed`를 계속 받아 [관측 정책](../policy/Observation.md)과 [감시 공백 정책](../policy/Coverage.md)으로 판정하고 `audit.incident`로 보고한다. 관찰과 보고만 한다.

## tangdown:주제

- 이 문서는 `audit` 의 `Serve` 이다

## tangdown:참조

- `감사` 는 `consumer/pkg/auditman` 에서 참조한다

## tangdown:업무

- `Serve` 를 한다면
  1. `감사`.`Serve` 한다
