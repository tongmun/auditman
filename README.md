# AuditMan

![버전 v0.0.1](https://img.shields.io/badge/version-v0.0.1-444444) [![통문 설치판 v0.0.1](https://img.shields.io/badge/tongctl-v0.0.1-222222)](https://github.com/tongmun/tongctl/releases/tag/v0.0.1)

웹서비스 파드에서 실제로 일어난 활동을 운영자가 적은 기준과 대조해, 설명되지 않는 활동과 감시가 끊긴 구간을 [MsgMan](../msgman)으로 보고한다. 쿠버토문도 같은 방법으로 감시한다. [통문 SDK](../tongmun/go)로 내부 WSS에 직접 연결한다.

감사맨은 관찰과 보고만 하며 파드를 멈추거나 격리하지 않는다. 센서를 설치하거나 Falco·Kubernetes 감사 로그를 직접 읽지 않는다. 기본값은 합성 시험이며 `observe`는 합성 입력만 처리한다. 비공개 설치판은 `serve`에서 실제 관측을 분리해 처리한다.

## 비공개 설치판의 준비 조건

### 첫 설치 사전 점검

`init-v2` 묶음은 `auditman-baseline`에 `bootstrap_only: true` 한 항목만 둔다. 이 모드에서는 실측 감시를 시작하지 않는다. MsgMan과 mTLS로 등록하고 상태 볼륨의 `state.json.preflight`와 비상 인계 볼륨의 `.preflight`에 점검 표지를 저장한 뒤 TCP 8082에서 설치 준비 검사를 받는다. 기존 감사 상태 파일이 있으면 사전 점검으로 시작하지 않는다. 첫 설치 묶음의 PVC는 모두 ReadWriteOnce다.

`verify-bootstrap`이 보내는 지정 명령은 아래 실측 요청과 같은 형식에 `action: preflight`를 쓴다. 요청을 확인하고 두 점검 표지를 다시 저장한 경우에만 원요청에 `{"synthetic":false,"status":"preflight","message":"요청 ID"}`로 답한다. 다른 발행자의 관측은 인수하지 않는다. 설치 단계에서는 검증 Job만 관측 발행을 승인한다.

이 결과로는 관리자 인증, 실제 서비스 접근, 독립 원장 인수나 실센서 활동을 증명할 수 없다. TCP 8081과 `status: ready` 응답은 계속 닫혀 있다. 운영 전환 시에는 사전 점검용 기준을 아래 실측 기준으로 교체하고 독립 공급자·감시자와 공유할 저장소 및 권한을 준비한 뒤 실측 준비 검사로 전환해야 한다.

### 실측 확인

**현재 실센서와 독립 원장 공급자가 연결되지 않아 비공개 설치판은 NotReady다.** 실관측 입력과 설치 확인 경로는 합성 자료로 검증했다. 운영 배포나 실제 긴급 알림 전송은 하지 않았다.

- `msgman_audit.live: true`일 때만 실제 관측과 실제 증거 요약을 요구한다. 관측과 다섯 증거 파일 모두 `synthetic: false`를 명시해야 한다. 표시는 자료의 진위를 증명하지 못한다. 발행 주체의 mTLS 신원과 주제 권한, 원장별 독립 파일 쓰기 권한을 별도로 보장해야 한다. 합성 상태 파일은 실관측 모드에서 재사용할 수 없다.
- 실센서 발행자, 감시 대상 서비스와 허용 동작, 운영자 인수 주체를 설치 환경에 맞춰 지정한다. MsgMan은 메시지를 중계하며 센서 역할을 맡지 않는다. 증거 폴더에 발행자·승인자·수신자·점검자·운영자의 최신 요약을 공급해야 한다.
- 내부 MsgMan 등록, 실제 관측과 승인된 수신자의 인수 대조, 상태 저장과 독립 인계가 준비된 경우에만 준비 검사에 성공해야 한다. 생존 신호, 검증 Job 자체의 요청, 합성 자료, 단순한 프로세스 실행만으로는 준비를 인정하지 않는다.
- `verify-bootstrap`은 MsgMan에서 `audit.observed`를 `auditman`에 지정 발행한다. 감사맨은 준비 조건이 충족될 때만 원요청을 참조하는 `audit.incident` 회신으로 결과를 알린다. 운영자의 사건 인수와 검증 Job의 설치 확인은 별개다.
- Kubernetes 리소스와 오프라인 이미지가 있어도 인증서 발급, MsgMan 주제 승인, 독립 볼륨 연결, 실제 센서·원장 공급과 운영자 인계 확인이 남는다. 저장형 XSS 감사는 꺼 둔다.

내부 준비 검사는 TCP 8081을 쓴다. MsgMan에 등록한 뒤 감시하는 각 서비스에서 허용된 동작을 확인하고, 최근 발행의 기대 대상 중 철회되지 않은 수신자의 인수를 독립 대조해야 한다. 서비스별 `silence`와 원장의 `grace` 이내로 관측이 갱신되어야 한다. 감시 공백, 미정산 전달 이상, 미발송 보고, 저장 또는 인계 실패가 있으면 준비 상태를 내린다. TCP 검사에서 업무 데이터를 보내지 않는다.

실관측의 `probe.json`에는 다음 여덟 필드만 가진 행 하나가 필요하다. `down`은 거짓이고 나머지는 모두 참이어야 한다. 독립 점검자가 같은 기준 시각에 관리자 인증, GateMan 방어 활성화, FrontMan의 `/api/front/home` 200과 `decisionStatus=connected`, TRMan의 `/api/trman/catalog` 200과 두 RoleMan 접근을 확인한 결과다. 통문에서 MFA를 마친 관리자 세션과 RoleMan mTLS를 통해 승인된 `ManagePage`(`GET /roleman/`)와 `ReadState`(`GET /api/roleman/state`) 모두 200이고 실제 관리 화면과 유효한 상태를 각각 반환해야 한다. 공개 화면이나 로그인 응답은 제외하며 화면, 상태 본문, 세션은 전달하지 않는다. 감사맨이 관리자 계정으로 직접 요청하지 않는다.

```json
{"down":false,"front_home_200":true,"decision_connected":true,"trman_catalog_200":true,"roleman_manage_page_200":true,"roleman_read_state_200":true,"gateman_enforcing":true,"admin_authenticated":true}
```

`verify-bootstrap`은 무작위 소문자 16진수 32자리 ID로 20초 이내에 `audit.observed` 명령을 보낸다. `recipient`와 `subject`는 `auditman`이고 내용은 `{"synthetic":false,"source":"runtime","service":"auditman","action":"heartbeat"}`이다. 성공할 때만 `reply_to`로 원요청을 지정해 `{"synthetic":false,"status":"ready","message":"요청 ID","roleman_manage_page_200":true,"roleman_read_state_200":true}`를 돌려준다. 별도 운영자 보고와 식별자를 섞지 않는다.

## 비공개 설치 입력

[Kustomize 명세](k8s/kustomization.yaml)는 `auditman` 네임스페이스에서 비루트 단일 파드를 사용한다. 오프라인 설치 묶음에는 `auditman/k8s/init.json`과 Linux amd64용 `auditman/oci`가 들어간다. 배포 전에 대상 노드에서 고정 다이제스트에 맞는 이미지를 사용할 수 있어야 한다. 외부 레지스트리에서 가져오지 않는다.

| 운영자가 준비할 항목 | 용도 |
|---|---|
| Secret `auditman-issuer-ca`, ConfigMap `auditman-msgman-ca`의 `ca.crt` | 네임스페이스 Issuer와 서버 신뢰 근거. cert-manager가 `auditman-client-tls` 발급 |
| MsgMan 승인 | `spiffe://tongmun.com/ns/auditman/sa/auditman`과 인스턴스 `auditman` 연결. 검증 Job에도 발행과 회신 구독 권한 필요 |
| ConfigMap `auditman-baseline`의 `baseline.yaml` | 실제 감시 대상·발행자·기준·운영자와 `msgman_audit.live: true` 지정. 이 파일이 없으면 컨테이너가 시작되지 않는다 |
| PVC `auditman-state` | 단일 기록자의 상태 파일. `ReadWriteOnce` |
| PVC `auditman-evidence`, `auditman-emergency` | `ReadWriteMany` 지원 스토리지 필요. 각각 `/audit/evidence` 읽기 전용, `/audit/emergency` 인계 기록용 |

입력 파일과 그 폴더에 감사맨이 쓸 수 있으면 실관측으로 인정하지 않는다. 마운트 경로와 원장별 권한은 배포 관리자가 격리해야 한다. 각 파일의 표시는 서명이 아니며, 감사맨은 원격 증거 생산자의 진술을 독립 확인하지 못한다. 점검자와 생산자의 신뢰가 갖춰지기 전에는 실감사를 검증했다고 볼 수 없다.

## 명령

| 명령 | 하는 일 |
|---|---|
| `auditman serve` | MsgMan에서 `audit.observed`를 계속 받아 판정하고 `audit.incident`를 발행한다 |
| `auditman observe <JSON>` | 합성 관측 한 건을 판정해 출력한다. MsgMan에 연결하거나 저장하지 않는다 |

| 환경변수 | 뜻 |
|---|---|
| `AUDITMAN_BASELINE` | 신뢰할 수 있는 운영자가 감시 대상, 버전별 기준, 승인한 배포를 적은 YAML 파일. 읽기 전용으로 제공한다. 시작할 때 한 번만 읽으므로 승인 내용 변경 뒤 다시 시작한다 |
| `AUDITMAN_STATE` | `serve`의 상태 파일. 없으면 만든다. 재시작 뒤에도 남는 곳에 두고 한 프로세스만 쓴다 |
| `TONGMUN_CLIENT_URL`, `_INSTANCE`, `_CA_FILE`, `_CERT_FILE`, `_KEY_FILE` | 내부 MsgMan Service의 WSS 주소와 상호 TLS 인증서. 통문을 경유하지 않는다 |

MsgMan에서 이 인스턴스에 `audit.observed` 구독과 `audit.incident` 발행 권한을 승인해야 한다.

감사맨은 첫 등록과 재접속 때 `subscription_rules: []`를 명시해 자기 인스턴스의 선택 조건을 해제한다. 승인된 `audit.observed` 배달은 생존 신호와 검증 요청, 형식 위반과 미승인 출처의 관측까지 받아야 한다. 발행자와 계약 검증은 수신 후 감사맨이 맡는다. 다른 수신자에게 지정된 메시지나 권한 밖의 주제는 받지 않는다.

`TONGMUN_CLIENT_URL`은 통문 SDK가 읽는 기존 환경변수다. 주소는 내부 MsgMan Service의 `wss://<서비스 DNS>:<포트>/ws`로 지정한다. 클라이언트는 이 주소 하나에 직접 접속한다. 통문이나 GateMan으로 우회하거나 파드별로 연결하지 않는다. 실제 대상 서비스의 신원은 설정한 주소, 신뢰 CA와 서버 인증서 검증에 달려 있다.

## 로컬 감사 현황

로컬 통문에서 `GET /auditman/`을 열면 현재 실행 방식과 준비 검사 상태만 보인다. 통문은 RoleMan의 `route/auditman` 자원에 대해 `AuditPage`를 확인한다. 감사맨은 통문이 위임한 이메일·추적 번호와 단일 `X-Tongmun-Local-Origin`이 해당 로컬 주소와 일치하는지 확인한다. 사건 원문, 내부 경로, 사용자 정보는 화면에 보내지 않는다.

- 초기 검증은 설치 전용 8082 준비 검사를 사용한다. 상시 감사는 시작하지 않는다.
- 상시 감사는 8081 준비 검사를 사용한다. 준비 상태만으로 개별 감사 결과를 판단할 수 없다.
- 합성 시험은 실제 관측을 하지 않으며 상시 감사 준비 검사 대상에서 제외한다.

설치 묶음은 실행 모드에 맞는 준비 검사를 사용해야 한다. 파드가 준비되지 않으면 통문에서 화면 자체에 연결할 수 없으므로 화면 응답 실패를 이상 없음으로 해석하지 않는다.

## 감사맨 소유 조회 명령

`serve`는 기존 관측 처리와 함께 [OpenAPI 명세](yongol/cli/api/openapi.yaml)의 읽기 전용 명령 두 개를 제공한다. 용골의 통문 인증·인가 명세 생성 지원판으로 생성한 `authz.json`에서 경로와 작업 이름을 확인한다. 통문은 Bearer 신원과 허용 사용자를 확인하고 RoleMan에서 각 작업을 인가한 뒤 프록시한다. 감사맨은 통문이 전달한 단일 이메일과 32자리 소문자 16진수 추적 번호를 검사한다. 이 헤더만으로 통문의 신원을 입증할 수 없으므로 NetworkPolicy를 집행하는 내부망에서 통문 파드에만 TCP 8080 접근을 허용한다. 감사맨 포트를 외부에 직접 공개하지 않는다.

| 작업 | 경로 | 범위 |
|---|---|---|
| `CommandSet` | `GET /api/auditman/commands` | `ReadStatus`의 경로, 인자와 결과 형식 |
| `ReadStatus` | `GET /api/auditman/commands/status?service=frontman` | LogMan 수신 목록에 지정된 서비스 한 개의 저장 집계 |

조회 결과에는 `service`, 조회 시각 `observed_at`, 수신 건수 `count`, 마지막 관측 시각 `last`, 공백 여부 `gap`만 들어간다. 수신 전에는 건수 0, 마지막 시각 `null`, 공백 `true`다. 스트림 공백이 열려 있거나 해당 서비스의 마지막 자료가 1분보다 오래되어도 공백으로 표시한다. LogMan 설정이 없거나 목록에 없는 서비스는 조회할 수 없다. 이 조회는 독립 원장의 인수나 감사맨의 준비 상태를 증명하지 않는다.

현재 설치 명세는 같은 ClusterIP Service에 조회 포트를 둔다. 준비 검사를 통과한 파드가 없으면 통문에서 조회할 수 없다. 이때 조회 실패를 수신 건수 0이나 정상 상태로 기록하지 않는다.

## 다른 파드 관측과 LogMan 수신

감사맨은 Kubernetes API를 직접 조회하지 않는다. 서비스 계정 토큰 자동 마운트는 꺼져 있다. 로그 수신은 선택 사항으로 기본값은 꺼짐이다. 다른 관측 공급자는 아래 인가 조건을 별도로 보장해야 한다.

1. 관측 공급자는 실제 namespace, 대상 워크로드, 관측 종류와 허용 범위를 확인한다. 공급자 자신의 mTLS 신원으로 RoleMan의 내부 `POST /v1/authorize`를 호출한다. 주체는 `tomun/auditman`이며 실제 승인 세대와 범위를 고정한 자원에 대해 관측은 `observe`, 로그 열람은 `read`로 판정한다. 요청과 일치하는 명시적 허용을 매번 확인한다. 세대 불명, 거부, 판정 실패에는 자료를 내주지 않는다.
2. Kubernetes API를 쓰는 수집자는 자신의 서비스 계정에 대상과 동작이 허용된 경우에만 읽는다. RoleMan의 허용으로 Kubernetes RBAC를 넓히지 않는다. 기존 관측에는 namespace와 승인 세대가 없으므로 공급자가 확인한 최소 요약만 감사맨에 지정 전달한다. 주제 구독과 선택 규칙은 대상별 접근 허가를 대신하지 않는다.
3. LogMan의 내부 실시간 로그는 보조 정보원이다. 로그 원문과 비밀을 감사 메시지에 넣지 않는다. 공백은 증거 부족으로 남기고, 로그 수신을 센서 생존 신호나 정상 동작으로 세지 않는다. 로그로 MsgMan 접수·승인·인수 원장 또는 별도 점검자의 증거를 채우지 않는다. 공급자 장애 중에도 기존 독립 대조와 긴급 인계를 계속한다.

첫 로그 연동 범위는 namespace와 워크로드 이름이 서비스명과 같은 대상이다. LogMan은 내부 mTLS `GET /v1/tail`에서 감사맨의 인증서 신원을 확인한다. 로컬 허용 목록과 RoleMan의 `log/<namespace>/<workload>/live` 열람 허가가 모두 필요하다. LogMan은 연결할 때마다 RoleMan에 권한을 확인하고 승인이 없으면 전달하지 않는다.

LogMan은 로그마다 표준 필드 최대 10개를 보낸다. 감사맨은 공백 표시를 포함해 한 연결에서 최대 200행까지 읽는다. 연결이 끝나면 5초 후 다시 연결하며 그 사이에는 로그가 누락될 수 있다. 과거 기록은 조회하지 않는다.

양쪽이 `X-Logman-Renewal: v1`에 동의하면 최대 55초짜리 권한을 45초마다 미리 확인한다. 정책 버전과 허용 대상이 같을 때만 연결을 유지한다. 갱신 제어행은 감사 자료나 센서 활동으로 집계하지 않으며, 만료 시각이 지났거나 잘못된 갱신은 거부한다. 재인가로 200행 상한이 초기화되지 않으며 연결은 최대 15분이다. 미지원 버전과 연결하면 최대 55초 후 끊고 재접속한다. 감사맨은 LogMan의 RoleMan 호출 자격 증명을 받지 않는다.

설치 명세의 LogMan 송신 허용 대상은 `logman` 네임스페이스 안에서 `app.kubernetes.io/name=logman`인 파드의 TCP 8443뿐이다. 실제로 사용하려면 별도 신뢰 CA와 감사맨 신원의 클라이언트 인증서를 읽기 전용으로 마운트하고 `msgman_audit.live: true`인 기준 YAML 최상위에 아래 블록을 추가한다. 현 설치판은 이 마운트와 설정을 제공하지 않는다. `bootstrap_only`와 로그 수신 설정을 함께 쓸 수 없다. 별도 합성 시험에서 수신과 재연결을 확인해도 설치된 감사맨의 상시 감사가 활성화되지는 않는다.

```yaml
logman:
  url: https://logman.logman.svc:8443/v1/tail
  ca_file: /logman/ca.crt
  cert_file: /logman/tls.crt
  key_file: /logman/tls.key
  services: [frontman]
```

수신기는 프록시나 리디렉션을 거치지 않고 TLS 1.3으로 연결한다. `X-Roleman-Version`은 RoleMan 정책 버전이다. 양수 한 개를 요구하고 이전에 저장한 버전보다 작으면 거부한다. 해당 헤더로 개별 토문의 승인 세대를 증명할 수는 없다. LogMan에서 대상별 인가를 확인하고, 감사맨도 `services`에 명시한 대상만 집계한다.

상태 파일의 `log_policy`에 정책 버전을, `logs`에 서비스별 수신 건수(`count`), 마지막 시각(`last`), 비식별 참조(`ref`)를 저장한다. 참조는 LogMan 구분자와 서비스명, 추적 번호를 함께 해시한 값이다. 시각이 역행하거나 마지막 시각과 참조가 모두 같은 행은 집계하지 않는다. 스트림은 실시간 단방향이며 재생과 건별 ACK를 지원하지 않는다. 이 수치는 전체 발생량이나 정확히 한 번 처리했다는 증명이 아니다.

공백 행, 비정상 형식, 허용되지 않은 서비스, 스트림 종료나 인가 실패는 LogMan 수신 공백으로 보고한다. 정기 재인가를 위한 연결 종료도 새 자료가 올 때까지 공백이다. 공백이 열린 동안 준비 검사를 내리고 새 유효 자료가 도착해야 복구한다. 개별 서비스의 무응답 여부는 기존 센서와 독립 원장으로 따로 확인한다.

사건의 `service`와 `version`은 관측 대상 서비스명과 배포 버전이다. 승인 세대를 나타내지 않는다. RoleMan은 사건을 재검토 계기로 삼을 수 있으나 실제 등록 주체와 현재 권한은 독립적으로 확인해야 한다.

## MsgMan 독립 감사

[전달 감사 정책](yongol/cli/services/policy/Delivery.md)은 발행자가 본 접수 응답, 독립된 승인 기록의 기대 수신자, 수신자가 자기 원장에 남긴 인수를 대조한다. 발행자와 메시지 ID를 함께 가명화한 키로 자료를 연결한다. 주제, 본문, 계정 정보와 원래 메시지 ID는 이 대조에 필요하지 않다. MsgMan이 이 세 원장과 독립 감시자의 점검 결과를 수정할 수 없어야 한다. 전달 재시도와 지연 관리는 MsgMan이 맡는다.

일반 전역 보고의 확정된 구독자 0명, 인수 필수 대상 미배정, 기대 목록 미상, 기한 전 지연을 구분한다. 독립 관측이 오래되면 감시 공백을 연다. 장애 관측이 있으면 장애를 기록한다. 독립 관측이 정상이고 인수 기한이 지난 뒤에만 누락을 의심한다. 다른 대상이 인수한 경우는 선별 누락 의심이다. 승인 밖 인수와 철회 뒤 인수도 구분해 기록한다.

MsgMan 파드 3개가 PostgreSQL 원장을 공유하는 구성에서 `LISTEN/NOTIFY`는 새 메시지를 확인하라는 신호다. 신호를 놓치면 MsgMan이 원장을 다시 조회한다. 감사맨은 그 신호나 중개 원장을 인수 증거로 쓰지 않는다. 독립적으로 정한 재조회 유예가 끝나기 전에 수신자 인수가 확인되면 누락 사건을 열지 않는다. 파드가 바뀌어도 발행자와 메시지 ID로 대조한다.

합성 시험에서는 MsgMan과 공용 DB 없이 사건 번호별 긴급 인계 파일을 쓴다. 복구 후 같은 사건 번호로 한 번만 정산한다. 인수가 필요한 사건을 운영자에게 지정 보고하고, 접수·운영자 인수·해결을 별도로 기록한다. 원래 관측의 수신 확인은 사건의 종결과 다르다. 지정 보고의 수신자가 없거나 응답이 사라져도 전역으로 바꾸지 않는다.

현재 [MsgMan 계약](../msgman/README.md)에서는 지정 대상이 없어도 발행 기록을 접수할 수 있다. 이 경우 수신자가 뒤에 등록하거나 발행자가 같은 ID로 재시도해도 소급 전달되지 않는다. 합성 시험에서는 독립 인수 증거가 생기기 전까지 미결 상태가 재시작 뒤에도 유지된다. 실제 재인계 절차는 아직 연결하지 않았다.

### 독립 감사 설정

`AUDITMAN_BASELINE` YAML의 최상위에 아래 블록을 추가하면 `serve`가 독립 감사와 지정 보고를 함께 켠다. 블록을 생략하면 기존 전역 보고를 유지한다. 빈 블록이나 불완전한 설정은 거절한다. 이전 경로의 미접수 보고와 미해결 사건이 있다면 기존 설정으로 먼저 정산한다.

```yaml
msgman_audit:
  operator: watch-operator
  evidence_dir: /audit/evidence
  grace: 1m
  emergency_dir: /audit/emergency
```

`operator`는 승인된 운영자 인스턴스다. `grace`는 허용할 증거 시차와 인수 대기 시간이며 1초 이상으로 정한다. MsgMan의 재조회 시간을 이 값에 포함한다. 두 폴더는 서로 겹치지 않는 별도의 절대 경로다. 상태 파일도 두 폴더 밖에 둔다. 경로는 관리자가 준비하며 프로그램이 권한을 부여하지 않는다. MsgMan과 공용 DB 계정에 쓰기 권한을 주지 않는다. 증거 폴더는 감사맨에 읽기 전용으로 제공하고 각 증거는 해당 원장 관리자만 쓸 수 있어야 한다. 긴급 인계 폴더는 감사맨 전용 쓰기 경로로 둔다. 이 제약은 파일시스템과 배포 권한으로 보장해야 한다.

### 합성 증거 파일

`evidence_dir`의 다섯 파일은 UTF-8 JSON 일반 파일이며 각각 최대 1 MiB다. 합성 형식은 `{"synthetic":true,"at":"2026-12-25T03:00:00Z","rows":[]}`이다. 실관측은 별도 경로에서 같은 요약 형식에 `synthetic: false`를 사용한다. 다섯 파일에 같은 최신 기준 시각을 쓴다. 시각은 시간대가 있는 RFC 3339다. 원장별로 완성한 파일을 한 번에 교체한다. 수집 기준 시각이 서로 다르거나 미래·과거 역행·유예 초과·파일 누락·형식 오류가 있으면 감시 공백을 기록한다. 배열은 빈 값도 `[]`로 쓴다. 모르는 필드와 중복 키는 허용하지 않는다.

| 파일 | `rows` 한 항목의 필수 필드 |
|---|---|
| `probe.json` | 독립 점검 결과 `{"down":false}` 한 건 |
| `publisher.json` | `key`, 발행자가 접수 응답을 확인한 `accepted_at` |
| `authority.json` | `key`, 발행 당시 승인 대상 배열 `expected`, 인수 시점에 이미 철회된 대상 또는 미인수 상태로 철회된 대상 배열 `revoked`, 한 명 이상 인수가 필수인지 나타내는 `required` |
| `receiver.json` | `key`, 인수한 대상 배열 `received`, 수신 원장 관측이 끊긴 미인수 대상 배열 `gaps` |
| `operator.json` | `incident`, `report`, `operator`, `step`, `at` |

`key`는 발행자와 메시지 ID를 함께 가명화한 값이다. 이 키와 대상 배열의 원소는 소문자 16진수 32자리다. 원래 식별자와 본문을 쓰지 않는다. 각 메시지에는 인수가 없어도 수신 원장 행이 필요하다. 승인 행 누락은 미상이고 빈 기대 목록은 대상 0명이다. 원장을 요약할 때는 미결 키와 인수·철회 증거를 다음 시점에도 유지한다. 감사맨이 확인하지 못한 자료가 사라진 것만으로는 해결을 인정하지 않는다.

### 인계와 확인

`emergency_dir/<사건 번호>.json` 한 파일이 해당 사건의 최신 보고와 고정 사유, 운영자, 시간 및 접수·인수·해결 상태를 담는다. MsgMan 연결 전에 이 파일부터 갱신한다. 파일 쓰기가 실패해도 지정 보고를 시도한다. 독립 감시자가 파일을 확인해야 하며 파일 생성 자체로 사람에게 통지가 도달했음을 증명할 수 없다. 감사맨이 멈추면 외부 감시자가 그 중단을 확인해야 한다.

운영자는 인계 파일 이름의 사건 번호를 `incident`에, 해당 파일의 최신 `report`와 `operator`를 같은 이름의 필드에 쓴다. `step`은 인수 `taken`과 해결 `resolved`를 서로 다른 행으로 시간 순서대로 둔다. 각 행의 `at`는 긴급 인계 성공(`handed_at`) 또는 MsgMan 접수(`accepted_at`) 중 먼저 일어난 시각보다 뒤여야 한다. 운영자는 MsgMan 중단 중에도 독립적으로 인수할 수 있다. 해결 시각은 인수보다 뒤여야 한다. 복구 보고도 최신 보고를 기준으로 다시 인수한다. 서비스 장애처럼 복구가 필요한 사건은 독립 증거에서 복구를 확인한 뒤에 해결한다. 기존 권한 위반 기록은 사라지지 않으며 운영자가 조치 완료를 별도 확인할 수 있다. 실제 알림 발송이나 외부 원장 수집은 수행하지 않는다.

## 기준 파일

```yaml
services:
  - name: web-demo
    publishers: {runtime: sensor-runtime, kubernetes: sensor-kubernetes}
    silence: 5m
    versions:
      1.0.0:
        exec: [doc-converter]
        connect: ["db.demo:5432"]
approvals:
  - service: web-demo
    version: 1.1.0
    target: web-demo
    action: deploy
    object: web-demo
    actor: deployer
    from: 2026-01-02T03:00:00Z
    until: 2026-01-02T04:00:00Z
```

- `publishers`: 출처마다 관측을 맡긴 토문 인스턴스. 적은 출처만 감시한다. `runtime`은 런타임 센서, `kubernetes`는 Kubernetes 감사 로그다. 한 출처가 다른 출처를 대신하지 않는다.
- `silence`: 허용하는 무수신 시간. 1초 이상. 수집기의 생존 신호 간격보다 길게 잡는다.
- `versions`: 버전마다 정상으로 보는 `exec`, `connect`, `write`의 대상. 배포는 여기에 적을 수 없다.
- `approvals`: 승인한 활동 한 건씩. 대상(서비스, 버전, `target`, `object`), 행동, 주체, 시간(`from` 이상 `until` 미만)이 모두 같아야 설명으로 인정한다. 관측이 스스로 승인을 주장하면 계약 위반이다.

## 배포본과 저장 자료 감사

용골의 `yongl audit SPECS ROOT --out FILE`로 만든 `yongol-audit/v1` 파일은 감사 대상과 분리해 보관한다. 서비스의 `publishers`에 `integrity`를 맡은 토문 인스턴스를 지정한다. 같은 서비스에 `baseline_path`로 기준 파일 경로를, `baseline_sha256`으로 독립적인 배포 승인 절차에서 확보한 파일 전체의 SHA-256 소문자 64자리 값을 적는다. 관측 발행자가 두 값을 정할 수 없도록 한다. 기준 파일이 없거나 해시·서비스·버전이 다르면 확인 불가다. 배열의 `null`은 미확정이며 빈 목록은 허용 항목이 없다는 뜻이다.

```json
{"synthetic":true,"source":"integrity","service":"web-demo","action":"file_check","version":"1.0.0","target":"web-demo-1","object":"bin/web","actor":"reader","evidence":"sensor-1","detail":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
```

[무결성 정책](yongol/cli/services/policy/Integrity.md)의 대조 대상은 관측의 `object`다. `target`은 파드나 워크로드를 가리킨다. 파일 경로와 해시, DB 구조와 권한, 프로세스와 연결, 쓰기 경로와 보안 설정을 대조하고 사건에 고정된 사유 `reason`을 남긴다. 원래의 `detail`과 `object`는 보고하지 않는다. 불변 파일의 해시 불일치와 삭제는 작업 승인이 있어도 보고한다. 대량 변경은 센서가 짧은 시간의 변화를 집계해 `bulk_change`로 보낸다. 변경 파일 수와 확장자가 달라진 수를 대조하고 승인 작업을 구분한다. 이 징후만으로 랜섬웨어 감염을 확정하지 않는다.

서비스의 `stored_xss_enabled`는 기본값과 자체 운영값이 모두 `false`다. `stored_xss`에는 본문이나 `detail`을 보내지 않는다. 꺼진 동안 본문 조회·수집·대기열 등록·파싱·정기 검사를 하지 않는다. `observe`는 `skipped`를 돌려주고 `serve`는 사건이나 정상 관측을 기록하지 않고 수신만 확인한다. 켠 경우에도 신뢰 기준의 `user_input`으로 확인된 열만 검사한다. 현재 합성 시험에서만 본문 공급자를 연결하며, 공급자가 없으면 확인 불가다. 실행 없이 정적으로 분류하므로 출력 화면에서 스크립트가 내용을 다시 조립한 결과는 판정할 수 없다.

## 관측 `audit.observed`

관측한 시각은 메시지의 `occurred_at`에 적는다. payload는 아래 항목만 받는다.

```json
{"synthetic":true,"source":"runtime","service":"web-demo","action":"exec","version":"1.0.0","target":"web-demo-1","object":"doc-converter","actor":"web","evidence":"falco-1"}
```

- `runtime`의 `action`은 `exec`, `connect`, `write`이고 `kubernetes`는 `deploy`다. `evidence`는 센서 쪽 원본 기록의 번호다.
- 활동이 없을 때도 수집기는 `{"synthetic":true,"source":"runtime","service":"web-demo","action":"heartbeat"}`를 보낸다. 이것으로 조용한 서비스와 끊긴 감시를 구분한다.
- 일반 식별자는 공백, `=`, `@`가 없는 128자 이내다. 무결성 관측의 파일·대량 변경·프로세스 경로는 4,096바이트까지 받는다. 식별자 꼴의 비밀까지 걸러내지는 못하므로 수집기가 명령줄, 환경변수, 인증 정보, 문서 내용을 빼고 보내야 한다.
- 지금보다 1분 넘게 앞선 시각은 받지 않는다. 미래의 관측은 공백을 가린다.

## 사건 `audit.incident`

| `kind` | 뜻 |
|---|---|
| `unexplained` | 기준이나 승인으로 설명되지 않는 활동 |
| `unversioned` | 버전·기준·대조 자료가 확인되지 않는 활동 |
| `untrusted` | 그 서비스와 출처를 맡지 않은 발행자의 메시지 |
| `malformed` | 등록된 발행자가 보낸, 계약을 어긴 메시지 |
| `gap` | 무수신 시간을 넘긴 감시 공백 |

- `status`는 처음이면 `open`, 같은 사건의 새 근거면 `repeated`, 공백 뒤 관측이 다시 들어오면 `recovered`다. 이어지는 보고는 `incident` 번호가 같다. `recovered`는 공백 동안 아무 일이 없었다는 뜻이 아니다. 활동 사건을 종결하는 보고는 없다.
- `object`는 싣지 않는다. `evidence`로 센서의 원본을 찾는다. `untrusted`와 `malformed`에는 발행자와 메시지 ID만 싣는다.
- 보고가 MsgMan에 접수된 뒤에만 관측을 `ack`한다. 도중에 끊기면 MsgMan이 관측을 다시 배달하고, 이미 보고한 근거는 다시 보고하지 않는다. 메시지 ID가 달라도 내용, 근거 번호, 시각이 같으면 같은 근거다. 근거는 7일 동안 기억한다.
- 공백은 관측이 오지 않아도 타이머로 찾는다. MsgMan과 끊긴 동안의 공백은 상태 파일에 적었다가 접속하면 보낸다. AuditMan 자신이 꺼져 있던 구간도 다음 관측에서 드러난다. 받은 시각이 아니라 관측한 시각으로 재므로 밀린 옛 관측은 공백을 닫지 않는다.
- AuditMan이 멈춰 있는 동안에는 아무 보고도 나가지 않는다. AuditMan이 살아 있는지는 밖에서 따로 보아야 한다.
- 상태 파일은 단일 기록자만 사용한다. 상태를 잃으면 공백과 중복 기록도 잃는다. 근거 건수 상한이 없고 저장할 때 전체를 다시 쓰므로 다량의 관측을 받기 전 보관 비용을 검증해야 한다. 서비스마다 배포 기준 한 버전을 지정하며 교체 중 다른 버전은 확인 불가로 남긴다.

[관측](yongol/cli/services/policy/Observation.md), [승인한 배포](yongol/cli/services/policy/Approval.md), [감시 공백](yongol/cli/services/policy/Coverage.md), [무결성](yongol/cli/services/policy/Integrity.md) 판정은 Tangdown 정책이 맡는다.

## 생성과 검증

용골 명세가 원본이다. 수신자 지정을 지원하는 [통문 SDK](../tongmun/go)를 같은 상위 폴더의 `tongmun/go`에서 읽는다. 생성한 코드는 고치지 않는다. `yongl gen`은 출력 폴더를 비우므로 새 폴더에만 쓴다.

```sh
ulimit -v 8000000
timeout 60 yongl check yongol &&
test ! -e artifacts &&
timeout 200 yongl gen yongol artifacts &&
(cd artifacts/backend && timeout 120 go build -o ../auditman ./cmd/auditman && timeout 300 go test -race ./pkg/auditman)
```

시험은 상호 TLS를 쓰는 모의 MsgMan을 프로세스 안에 띄우고 실제 통문 SDK로 접속한다. 운영 MsgMan이나 클러스터에는 연결하지 않는다.

`TestMsgManThreePodsLedgerRecovery`는 하나의 WSS 주소에서 세 논리 파드로 연결을 바꾸며 공유 메모리 원장과 주기 조회 한 차례를 모의한다. `TestPollingDelayAndMissingReceipt`는 독립 인수 증거로 재조회 중 지연과 선별 누락을 구분한다. 실제 Kubernetes 부하 분산과 PostgreSQL 통지 시험은 이 저장소에서 수행하지 않는다.

## 합성 시험

위의 기준 파일을 `baseline.yaml`로 저장하고 실행한다. 실제 관측은 넣지 않는다.

```sh
ulimit -v 8000000
AUDITMAN_BASELINE=baseline.yaml timeout 10 artifacts/auditman observe '{"publisher":"sensor-runtime","id":"demo-1","occurred_at":"2026-01-02T03:30:00Z","payload":{"synthetic":true,"source":"runtime","service":"web-demo","action":"exec","version":"1.0.0","target":"web-demo-1","object":"sh","actor":"web","evidence":"falco-1"}}'
```

`{"judgment":"unexplained"}`가 나온다. 판정의 뜻은 [합성 관측 판정](yongol/cli/services/audit/Observe.md)에 있다.
