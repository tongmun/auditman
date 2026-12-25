# 감사 현황

## tangdown:주제

- 이 문서는 `web` 의 `AuditPage` 이다

## tangdown:참조

- `감사` 는 `consumer/pkg/auditman` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `AuditPage` 를 한다면
  1. {email: 맥락["query"]["x-tongmun-email"], trace: 맥락["query"]["x-tongmun-trace-id"], local-origin: 맥락["query"]["x-tongmun-local-origin"]} 로 `감사`.`AuditPage` 해서 {content: 맥락["page"]["content"], policy: 맥락["page"]["policy"]} 에 쓴다
  2. {name: "Content-Security-Policy", value: 맥락["page"]["policy"]} 로 `response`.`Header` 한다
  3. {content: 맥락["page"]["content"], filename: "auditman.html", content-type: "text/html; charset=utf-8", disposition: "inline"} 로 `response`.`File` 한다
