# 서비스 로그 집계

## tangdown:주제

- 이 문서는 `web` 의 `ReadStatus` 이다

## tangdown:참조

- `감사` 는 `consumer/pkg/auditman` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `ReadStatus` 를 한다면
  1. {email: 맥락["query"]["x-tongmun-email"], trace: 맥락["query"]["x-tongmun-trace-id"], service: 맥락["query"]["service"]} 로 `감사`.`ReadStatus` 해서 {service: 맥락["result"]["service"], observed-at: 맥락["result"]["observed-at"], count: 맥락["result"]["count"], last: 맥락["result"]["last"], gap: 맥락["result"]["gap"]} 에 쓴다
  2. {service: 맥락["result"]["service"], observed_at: 맥락["result"]["observed-at"], count: 맥락["result"]["count"], last: 맥락["result"]["last"], gap: 맥락["result"]["gap"]} 로 `response`.`JSON` 한다
