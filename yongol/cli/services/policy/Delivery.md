# 전달 감사

MsgMan이 메시지를 전달한 결과를 키마다 수신자 한 명씩 판정한다. 검출만 한다.

`delivery`의 값은 모두 참·거짓이다. 거짓도 반드시 적는다.

- `accepted`: 발행자 측에 접수 응답의 증거가 있는지
- `expectedKnown`: 독립적으로 승인된, 발행 당시의 기대 수신자 목록이 확정됐는지
- `expected`: 이 대상이 그 목록에 있는지
- `received`: 수신자 원장에 인수 기록이 있는지
- `revoked`: 인수 시점에 이미 철회됐거나, 인수하지 않은 채 철회됐는지
- `observed`: 증거를 정상으로 수집했는지
- `brokerDown`: 독립 관측에서 MsgMan이 장애였는지
- `expired`: 인수 기한이 지났는지
- `peerReceived`: 기대한 다른 대상이 인수했는지
- `required`: 지정이나 명령처럼 최소 한 명이 인수해야 하는지. 대상이 0명이어도 경고한다

## 판정

위에서부터 먼저 맞는 하나다. 사안끼리 겹치지 않는다.

| 코드 | 사안 | 뜻 |
|---|---|---|
| `unauthorized` | `DeliveryUnauthorized` | 철회된 대상이나 확정된 목록 밖의 대상이 인수했다 |
| `unknown` | `DeliveryUnknown` | 발행자 증거가 없거나 기대 목록이 확정되지 않았다 |
| `received` | `DeliveryReceived` | 허용된 대상이 인수했다 |
| `revoked` | `DeliveryRevoked` | 인수하지 않은 채 철회됐다 |
| `unassigned` | `DeliveryUnassigned` | 인수가 필수인데 기대 대상이 아니다 |
| `unsubscribed` | `DeliveryUnsubscribed` | 인수가 필수가 아니고 기대 대상도 아니다 |
| `gap` | `DeliveryGap` | 증거 수집이 끊겨 미인수를 확정할 수 없다 |
| `outage` | `DeliveryOutage` | MsgMan 장애 중의 미인수다 |
| `delay` | `DeliveryDelay` | 기한 전의 미인수다 |
| `selective_missing` | `DeliverySelectiveMissing` | 다른 대상은 인수했는데 이 대상만 기한까지 인수하지 않았다 |
| `missing` | `DeliveryMissing` | 기한까지 인수하지 않았고 인수한 다른 대상도 없다 |

`DeliveryOutside`(확정된 목록 밖), `DeliveryConfirmed`(발행자 증거와 기대 목록이 모두 확정), `DeliveryPending`(기대 대상의 미인수)은 다른 사안이 쓰는 중간 판정이며 코드로 내지 않는다.

## tangdown:주제

- 이 문서는 `policy` 의 `Delivery` 이다

## tangdown:참조

- `비교` 는 `tangstd/expression` 에서 참조한다

## tangdown:규칙

- `판정 대상` 은 {value: true} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `접수 확인` 은 {value: 맥락["delivery"]["accepted"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `기대 목록 미확정` 은 {value: 맥락["delivery"]["expectedKnown"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `기대 대상` 은 {value: 맥락["delivery"]["expected"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `기대 밖` 은 {value: 맥락["delivery"]["expected"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `인수 확인` 은 {value: 맥락["delivery"]["received"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `철회 확인` 은 {value: 맥락["delivery"]["revoked"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `철회 없음` 은 {value: 맥락["delivery"]["revoked"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `수집 정상` 은 {value: 맥락["delivery"]["observed"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `수집 공백` 은 {value: 맥락["delivery"]["observed"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `장애 확인` 은 {value: 맥락["delivery"]["brokerDown"]} 을 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `장애 없음` 은 {value: 맥락["delivery"]["brokerDown"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `기한 전 미확인` 은 {value: 맥락["delivery"]["expired"], target: false} 를 기준으로 하는 `비교`.`NotEquals` 쓰는 규칙이다
- `다른 대상 인수` 는 {value: 맥락["delivery"]["peerReceived"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `다른 대상 미인수` 는 {value: 맥락["delivery"]["peerReceived"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `필수 아님 미확인` 은 {value: 맥락["delivery"]["required"], target: false} 를 기준으로 하는 `비교`.`NotEquals` 쓰는 규칙이다

## tangdown:사안

- `DeliveryOutside` 의 경우에
  1. `기대 밖` 은 일반 규칙이다
  2. `기대 목록 미확정` 은 예외 규칙이다
  3. `기대 목록 미확정` 이면 `기대 밖` 무효다
- `DeliveryConfirmed` 의 경우에
  1. `접수 확인` 은 일반 규칙이다
  2. `기대 목록 미확정` 은 예외 규칙이다
  3. `기대 목록 미확정` 이면 `접수 확인` 무효다
- `DeliveryUnauthorized` 의 경우에
  1. `인수 확인` 은 일반 규칙이다
  2. `철회 없음` 은 예외 규칙이다
  3. `확정 기대 밖` 은 `DeliveryOutside` 판정 쓰는 예외 규칙이다
  4. `철회 없음` 이면 `인수 확인` 무효다
  5. `확정 기대 밖` 이면 `철회 없음` 무효다
- `DeliveryUnknown` 의 경우에
  1. `판정 대상` 은 일반 규칙이다
  2. `증거 확정` 은 `DeliveryConfirmed` 판정 쓰는 예외 규칙이다
  3. `허용 안 된 인수` 는 `DeliveryUnauthorized` 판정 쓰는 예외 규칙이다
  4. `증거 확정` 이면 `판정 대상` 무효다
  5. `허용 안 된 인수` 면 `판정 대상` 무효다
- `DeliveryReceived` 의 경우에
  1. `인수 확인` 은 일반 규칙이다
  2. `허용 안 된 인수` 는 `DeliveryUnauthorized` 판정 쓰는 예외 규칙이다
  3. `증거 미확정` 은 `DeliveryUnknown` 판정 쓰는 예외 규칙이다
  4. `허용 안 된 인수` 면 `인수 확인` 무효다
  5. `증거 미확정` 이면 `인수 확인` 무효다
- `DeliveryRevoked` 의 경우에
  1. `철회 확인` 은 일반 규칙이다
  2. `인수 확인` 은 예외 규칙이다
  3. `증거 미확정` 은 `DeliveryUnknown` 판정 쓰는 예외 규칙이다
  4. `인수 확인` 이면 `철회 확인` 무효다
  5. `증거 미확정` 이면 `철회 확인` 무효다
- `DeliveryUnsubscribed` 의 경우에
  1. `기대 밖` 은 일반 규칙이다
  2. `인수 확인` 은 예외 규칙이다
  3. `철회 확인` 은 예외 규칙이다
  4. `증거 미확정` 은 `DeliveryUnknown` 판정 쓰는 예외 규칙이다
  5. `필수 아님 미확인` 은 예외 규칙이다
  6. `인수 확인` 이면 `기대 밖` 무효다
  7. `철회 확인` 이면 `기대 밖` 무효다
  8. `증거 미확정` 이면 `기대 밖` 무효다
  9. `필수 아님 미확인` 이면 `기대 밖` 무효다
- `DeliveryUnassigned` 의 경우에
  1. `기대 밖` 은 일반 규칙이다
  2. `인수 확인` 은 예외 규칙이다
  3. `철회 확인` 은 예외 규칙이다
  4. `증거 미확정` 은 `DeliveryUnknown` 판정 쓰는 예외 규칙이다
  5. `구독 안 함` 은 `DeliveryUnsubscribed` 판정 쓰는 예외 규칙이다
  6. `인수 확인` 이면 `기대 밖` 무효다
  7. `철회 확인` 이면 `기대 밖` 무효다
  8. `증거 미확정` 이면 `기대 밖` 무효다
  9. `구독 안 함` 이면 `기대 밖` 무효다
- `DeliveryPending` 의 경우에
  1. `기대 대상` 은 일반 규칙이다
  2. `인수 확인` 은 예외 규칙이다
  3. `철회 확인` 은 예외 규칙이다
  4. `증거 미확정` 은 `DeliveryUnknown` 판정 쓰는 예외 규칙이다
  5. `인수 확인` 이면 `기대 대상` 무효다
  6. `철회 확인` 이면 `기대 대상` 무효다
  7. `증거 미확정` 이면 `기대 대상` 무효다
- `DeliveryGap` 의 경우에
  1. `미인수` 는 `DeliveryPending` 판정 쓰는 일반 규칙이다
  2. `수집 정상` 은 예외 규칙이다
  3. `수집 정상` 이면 `미인수` 무효다
- `DeliveryOutage` 의 경우에
  1. `미인수` 는 `DeliveryPending` 판정 쓰는 일반 규칙이다
  2. `수집 공백` 은 예외 규칙이다
  3. `장애 없음` 은 예외 규칙이다
  4. `수집 공백` 이면 `미인수` 무효다
  5. `장애 없음` 이면 `미인수` 무효다
- `DeliveryDelay` 의 경우에
  1. `미인수` 는 `DeliveryPending` 판정 쓰는 일반 규칙이다
  2. `수집 공백` 은 예외 규칙이다
  3. `장애 확인` 은 예외 규칙이다
  4. `기한 전 미확인` 은 예외 규칙이다
  5. `수집 공백` 이면 `미인수` 무효다
  6. `장애 확인` 이면 `미인수` 무효다
  7. `기한 전 미확인` 이면 `미인수` 무효다
- `DeliverySelectiveMissing` 의 경우에
  1. `미인수` 는 `DeliveryPending` 판정 쓰는 일반 규칙이다
  2. `수집 공백` 은 예외 규칙이다
  3. `장애 확인` 은 예외 규칙이다
  4. `기한 전` 은 `DeliveryDelay` 판정 쓰는 예외 규칙이다
  5. `다른 대상 미인수` 는 예외 규칙이다
  6. `수집 공백` 이면 `미인수` 무효다
  7. `장애 확인` 이면 `미인수` 무효다
  8. `기한 전` 이면 `미인수` 무효다
  9. `다른 대상 미인수` 면 `미인수` 무효다
- `DeliveryMissing` 의 경우에
  1. `미인수` 는 `DeliveryPending` 판정 쓰는 일반 규칙이다
  2. `수집 공백` 은 예외 규칙이다
  3. `장애 확인` 은 예외 규칙이다
  4. `기한 전` 은 `DeliveryDelay` 판정 쓰는 예외 규칙이다
  5. `다른 대상 인수` 는 예외 규칙이다
  6. `수집 공백` 이면 `미인수` 무효다
  7. `장애 확인` 이면 `미인수` 무효다
  8. `기한 전` 이면 `미인수` 무효다
  9. `다른 대상 인수` 면 `미인수` 무효다
