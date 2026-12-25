# 배포 무결성

파드에서 관측한 변화 한 건을 용골이 배포본과 함께 낸 신뢰 기준과 대조한다. 검출과 보고만 한다. 파일을 읽고 비교하는 동작은 `pkg/auditman`의 `baseline_*.go`에 있고, 이 문서는 예외 관계를 정한다.

`integrity`의 값은 모두 참·거짓이다. 거짓도 반드시 적는다.

- `enabled`: 켜진 검사인지. 저장된 XSS 검사만 끌 수 있고 기본은 꺼짐이다
- `valid`: 관측이 아래 계약을 지켰는지
- `known`: 판정에 쓸 기준과 관측이 모두 확정됐는지
- `deviated`: 확정된 기준에서 벗어났는지
- `immutable`: 승인으로 설명할 수 없는 이탈인지. 불변 배포본·이미지의 불일치와 저장된 실행 위험이 해당한다
- `approved`: 운영자가 승인한 작업과 서비스, 버전, 대상, 주체, 시간이 모두 일치하는지. 호출자가 [승인한 배포](Approval.md)로 확인해 넘긴다

승인은 이탈만 설명한다. 확정되지 않은 기준을 채우지 못하고, `immutable`인 이탈을 가리지 못한다.

## 기준 읽기

`loadBaseline(path, pin, service, version)`은 용골이 낸 JSON 기준을 읽는다. `pin`은 기준 파일과 다른 경로로 승인한 파일 전체의 SHA-256(소문자 16진수 64자)이다. 기준 파일 옆의 해시나 관측에서 온 값을 `pin`으로 쓰지 않는다. 다음 가운데 하나라도 어긋나면 `nil`이다.

- 파일의 해시가 `pin`과 같다
- `format`이 `yongol-audit/v1`이고 `service`와 `version`이 같다
- 모든 키가 한 번씩 있고 모르는 키가 없다
- `files`는 비어 있지 않고, 경로는 배포 루트에서 시작하는 상대 slash 경로이며 겹치지 않는다

`database`, `user_input`, `egress`, `writable`, `processes`, `admin_roles`, `security`, `image_digest`의 `null`은 미확정이다. `database` 안의 `tables`와 `columns`도 `null`이면 그 부분만 미확정이다. 빈 배열은 허용한 것이 없다는 확정이다. `user_input`은 부분 목록이므로 목록에 없는 열을 안전하다고 보지 않는다.

## 호출

`inspectIntegrity(b, action, target, detail, approved, xssEnabled)`는 `judgment`와 `reason`을 돌려준다. `reason`은 고정 코드다. 대상 이름, 해시, 본문을 담지 않는다. `detail`의 키는 모두 필수이고, 모르는 키나 겹친 키가 있으면 `malformed`다.

| `action` | `target` | `detail` |
|---|---|---|
| `file_create`, `file_change`, `file_check` | 파일 경로 | `{"sha256": 문자열 또는 null}`. 해시를 구하지 못했으면 `null` |
| `file_delete` | 파일 경로 | `{}` |
| `bulk_change` | 변경이 일어난 폴더 | `{"files": 정수, "extensions_changed": 정수}`. 바뀐 파일 수와 그중 확장자가 바뀐 수 |
| `stored_xss` | `database.schema.table.column` | `{"format": "html"·"markdown"·"text", "body": 문자열}`. `format`은 화면에 내보내는 방식이다 |
| `db_schema` | 데이터베이스 이름 | `{"tables": [{"schema", "name", "columns": [{"name", "type", "nullable"}]}]}`. 그 데이터베이스의 표 전체 |
| `admin_role` | 역할 이름 | `{"granted": 참·거짓}`. 관리자 권한을 얻었으면 참, 잃었으면 거짓 |
| `process` | 실행 파일 | `{}` |
| `egress` | 목적지 | `{}` |
| `write` | 파일 경로 | `{}` |
| `security` | 워크로드 이름 | `{"run_as_non_root", "read_only_root_filesystem", "allow_privilege_escalation": 참·거짓, "image_digest": 문자열 또는 null}` |

- 배포 루트 안의 경로는 기준의 `files`처럼 상대 경로로, 밖의 경로는 절대 경로로 넘긴다. 심볼릭 링크는 호출자가 풀어서 넘긴다. 같은 파일을 다른 표기로 넘기면 대조할 수 없다.
- `writable`의 항목은 그 경로와 하위 경로를 뜻한다. `files`에 있는 파일은 `writable` 아래에 있어도 불변으로 본다.
- `process`와 `egress`, 데이터베이스의 자료형은 기준과 글자까지 같아야 한다. 호출자가 용골과 같은 표기로 맞춘다.
- `bulk_change`는 호출자가 짧은 시간의 대량 변경으로 묶은 관측이다. 대량의 문턱값은 여기서 정하지 않는다. 가변 경로에서 일어나도 승인이 없으면 설명되지 않는다. 불변 파일이 든 폴더의 대량 변경은 승인이 있어도 확인불가이며, 파일마다 `file_check`로 다시 확인한다.

## 판정

- `explained`: `match`, `writable_path`, `approved_work`, `text_rendered`, `code_example`, `encoded_text`, `static_text`
- `unexplained`: `hash_mismatch`, `immutable_deleted`, `immutable_write`, `image_mismatch`, `file_unlisted`, `write_unlisted`, `bulk_change`, `bulk_extension_change`, `active_content`, `schema_mismatch`, `database_unlisted`, `admin_mismatch`, `process_unlisted`, `egress_unlisted`, `security_mismatch`
- `unversioned`(확인불가): `baseline_missing`, `baseline_undefined`, `hash_unknown`, `image_unknown`, `immutable_scope`, `input_unlisted`, `body_unresolved`, `policy_failed`
- `malformed`: `action_unknown`, `target_invalid`, `detail_invalid`
- `skipped`: `xss_disabled`

## 저장된 XSS

`xssEnabled`가 거짓이면 `target`과 `detail`을 보지 않고 `skipped`를 돌려준다. 호출자도 기능이 꺼져 있으면 본문을 조회하거나 수집하거나 대기열에 넣지 않는다. 켜는 것은 합성 시험에서만 한다.

본문은 실행하지 않고 글자만 검사한다. 스크립트나 삽입 요소, 이벤트 속성, 실행되는 주소가 있으면 위험으로 본다. 닫히지 않은 태그와 주석·속성 안의 태그도 위험 쪽으로 본다. 브라우저마다 해석이 달라 안전하다고 확인할 수 없기 때문이다.

- `code_example`: 위험한 표기가 Markdown 코드 안에만 있다. 코드 밖에 HTML이 있거나 코드의 경계가 분명하지 않으면 인정하지 않는다. HTML의 `<code>`는 안의 태그를 막지 못하므로 코드 예시로 보지 않는다
- `encoded_text`: HTML 엔티티로 바꾼 글자를 되돌려야만 위험하다
- `text_rendered`: 글자 그대로 내보내는 형식이다

정적 검사이므로 `static_text`는 위험한 표기를 찾지 못했다는 뜻이다. 화면의 스크립트가 본문을 다시 조립해 생기는 실행은 찾지 못한다.

## tangdown:주제

- 이 문서는 `policy` 의 `Integrity` 이다

## tangdown:참조

- `비교` 는 `tangstd/expression` 에서 참조한다

## tangdown:규칙

- `검사 꺼짐` 은 {value: 맥락["integrity"]["enabled"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `무결성 계약 미확인` 은 {value: 맥락["integrity"]["valid"]} 를 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `신뢰 기준 확인` 은 {value: 맥락["integrity"]["known"]} 을 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `신뢰 기준 미확인` 은 {value: 맥락["integrity"]["known"]} 을 기준으로 하는 `비교`.`IsNotTrue` 쓰는 규칙이다
- `이탈 없음 미확인` 은 {value: 맥락["integrity"]["deviated"], target: false} 를 기준으로 하는 `비교`.`NotEquals` 쓰는 규칙이다
- `승인 작업` 은 {value: 맥락["integrity"]["approved"]} 를 기준으로 하는 `비교`.`IsTrue` 쓰는 규칙이다
- `불변 이탈 없음 미확인` 은 {value: 맥락["integrity"]["immutable"], target: false} 를 기준으로 하는 `비교`.`NotEquals` 쓰는 규칙이다

## tangdown:사안

- `IntegritySkipped` 의 경우에
  1. `검사 꺼짐` 은 일반 규칙이다
- `IntegrityMalformed` 의 경우에
  1. `무결성 계약 미확인` 은 일반 규칙이다
  2. `검사 꺼짐` 은 예외 규칙이다
  3. `검사 꺼짐` 이면 `무결성 계약 미확인` 무효다
- `IntegrityUnexplained` 의 경우에
  1. `이탈 없음 미확인` 은 일반 규칙이다
  2. `검사 꺼짐` 은 예외 규칙이다
  3. `무결성 계약 미확인` 은 예외 규칙이다
  4. `승인 작업` 은 예외 규칙이다
  5. `불변 이탈 없음 미확인` 은 예외 규칙이다
  6. `검사 꺼짐` 이면 `이탈 없음 미확인` 무효다
  7. `무결성 계약 미확인` 이면 `이탈 없음 미확인` 무효다
  8. `승인 작업` 이면 `이탈 없음 미확인` 무효다
  9. `불변 이탈 없음 미확인` 이면 `승인 작업` 무효다
- `IntegrityUnversioned` 의 경우에
  1. `신뢰 기준 미확인` 은 일반 규칙이다
  2. `검사 꺼짐` 은 예외 규칙이다
  3. `무결성 계약 미확인` 은 예외 규칙이다
  4. `미설명 이탈` 은 `IntegrityUnexplained` 판정 쓰는 예외 규칙이다
  5. `검사 꺼짐` 이면 `신뢰 기준 미확인` 무효다
  6. `무결성 계약 미확인` 이면 `신뢰 기준 미확인` 무효다
  7. `미설명 이탈` 이면 `신뢰 기준 미확인` 무효다
- `IntegrityExplained` 의 경우에
  1. `신뢰 기준 확인` 은 일반 규칙이다
  2. `검사 꺼짐` 은 예외 규칙이다
  3. `무결성 계약 미확인` 은 예외 규칙이다
  4. `미설명 이탈` 은 `IntegrityUnexplained` 판정 쓰는 예외 규칙이다
  5. `검사 꺼짐` 이면 `신뢰 기준 확인` 무효다
  6. `무결성 계약 미확인` 이면 `신뢰 기준 확인` 무효다
  7. `미설명 이탈` 이면 `신뢰 기준 확인` 무효다
