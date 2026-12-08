# 다중 증거 기반 Windows 악성코드 분석 지원 플랫폼

## 1. 프로젝트 개요

공식 과제명은 **「다중 증거 기반 Windows 악성코드 분석 지원 플랫폼 구축」**이다(2026-10-25 과제명 변경 신청, ADR-022). 변경 전 과제명은 「Windows 악성코드 로더의 초기 실행 행위 분석 및 탐지 룰 검증 프레임워크 구축」이며, 저장소 이름 `loader-detection-workbench`는 당분간 유지한다.

본 저장소의 소프트웨어 산출물은 **Local Detection-as-Code Workbench**이다. 다양한 Windows 악성코드 패밀리의 정적·동적 증거를 Case 단위로 수집·구조화하고, 탐지 가설과 YARA·Sigma 룰을 작성해 악성·정상 데이터에서 반복 검증하며, 케이스별 보고서를 생성하는 로컬 분석 플랫폼이다.

**상태: 진행 중(2026-11-24 기준).** 기능 동결 기한은 2026-11-24이며, 확정 사항 34건을 모두 확정했고 제출용 보고서 작성이 남아 있다.
실제 작업 상태는 [`PLANS.md`](PLANS.md)를 기준으로 한다.

## 2. 정량 목표와 현재 상태

| 지표 | 목표 | 현재(2026-11-24) |
|---|---:|---|
| 분석 케이스 | 6개 이상 | 상세 분석(dev) 6건 증거 수집 완료. 추가 dev 3건, unseen 6건, 정상 7건 별도 |
| YARA 룰 | 6개 이상 | 동결 6개 |
| Sigma 룰 | 6개 이상 | 동결 6개 |
| 개별 분석 보고서 | 6편 이상 | dev 6건 원본 보고서(Markdown·HTML) 생성, 확정 사항 34/34. 제출용 한국어 요약본은 작성 전 |
| 최종보고서 | 1편 | 작성 전 |
| 논문 초안 | 1편 | 작성 전 |

### 평가 결과 요약

샘플은 MalwareBazaar의 Amadey·PureCrypter·HijackLoader이며 dev/unseen은 상세 분석 전에 무작위로
나눠 동결했다. unseen 평가는 동결 룰을 룰마다 한 번만 실행했다.

| 구분 | 룰 | unseen 탐지 | 정상 오탐(FP) |
|---|---|---|---|
| 최종 unseen 평가 | 동결 룰 10개(YARA 4, Sigma 6) | Case 6건 중 3건(룰 1개 이상 매치) | 0 |
| 사후 평가(위 수치에 합치지 않음) | eval 이후 dev 데이터로 작성한 YARA 2개 | 6건 중 1건(이미 탐지된 Case) | 0 |

해석할 때 다음 한계를 함께 본다.

- unseen은 6건이고, 정상 비교는 Case 단위로 YARA 2건·Sigma 5건뿐이다. 정상 설치 프로그램은 비교군에
  없다. 비율이 아니라 분모를 함께 읽는다.
- unseen 1건(CASE-0018)은 VM 실행이 두 번 실패해 Sigma로는 평가할 수 없었다(`not_evaluable`).
- Amadey dev 3건은 서로 다른 Amadey 파일로는 2종이다. 한 샘플이 다른 샘플 전체를 품고 있다.
- 분석한 패밀리는 로더·크립터 3종이다. 다른 유형의 악성코드로 일반화하지 않는다.

동결 룰 본문, 벤치마크, 검증 기록과 확정 사항은 저장소 밖 분석 Project에 있는 런타임 데이터이며 이
저장소에는 포함하지 않는다.

Workbench의 자동 생성 범위는 **개별 분석 보고서의 Markdown·HTML 출력**까지이다. 최종보고서와 논문 초안은 케이스별 결과를 바탕으로 사용자가 직접 통합 작성한다.

## 3. 핵심 원칙

1. AI가 없어도 전체 핵심 파이프라인이 작동해야 한다.
2. 실제 악성 샘플보다 무해한 시뮬레이터로 프레임워크를 먼저 완성한다.
3. 정적 PE 분석과 Sysmon은 모든 케이스의 필수 증거이다.
4. Procmon과 PCAP은 행위 특성에 따라 조건부로 수집한다.
5. YARA·Sigma는 악성 데이터와 정상 비교 데이터에서 반복 검증한다.
6. AI는 탐지 룰의 최종 결정자가 아니라 분석 보조자이다.
7. 모든 자동 실행은 사용자 승인, 시간 제한, VM 복원을 전제로 한다.
8. 공개 산출물에는 실제 악성 샘플과 민감한 원본 로그를 포함하지 않는다.

## 4. 문서 안내

- `docs/00-document-map.md`: 문서 체계와 읽는 순서
- `docs/01-project-brief.md`: 문제 정의, 목표, 성공 기준
- `docs/02-requirements.md`: 기능·비기능 요구사항
- `docs/03-mvp-scope.md`: MVP 범위와 제외 범위
- `docs/04-architecture.md`: 시스템 구조와 데이터 흐름
- `docs/05-data-model.md`: 주요 엔터티와 작업공간 구조
- `docs/06-cli-and-ui-design.md`: CLI 우선 및 로컬 웹 UI 구조
- `docs/07-vm-orchestration.md`: VirtualBox 기반 분석 VM 설계 (ADR-018)
- `docs/25-vm-execution-runbook.md`: VM 실행 런 사용·잠금 해제 절차 (ADR-024)
- `docs/08-detection-validation.md`: YARA·Sigma 검증 기준
- `docs/09-reporting-and-publication.md`: 보고서와 공개 정책
- `docs/10-test-plan.md`: 테스트 전략
- `docs/11-security-and-safety.md`: 악성코드 취급 안전 원칙
- `docs/12-roadmap-and-milestones.md`: 구현 순서와 마일스톤
- `docs/13-definition-of-done.md`: 완료 정의
- `docs/14-decision-register.md`: 결정 사항 요약
- `docs/15-initial-backlog.md`: 초기 개발 백로그
- `docs/16-risk-register.md`: 위험과 대응 방안
- `docs/17-development-workflow.md`: 작업 접수·승인·구현·검증 절차
- `docs/24-sysmon-v2-vm-snapshot-procedure.md`: Sysmon v2 설정과 클린 스냅샷 생성
- `docs/26-sample-acquisition-guide.md`: 평가용 실제 샘플 확보·등록·분할 절차
- `docs/local-platform-ui-contract.md`: 로컬 UI 경로·보안 계약
- `docs/adr/`: Architecture Decision Record
- `docs/templates/`: 이슈·주간일지·보고서·ADR 템플릿

## 5. 구현 순서

핵심 전략은 **수직적 슬라이스를 먼저 완성한 뒤 자동화 범위를 확장하는 것**이다.

```text
수동 Case Bundle 등록
→ 정적 PE 분석
→ Sysmon 이벤트 정규화
→ 탐지 가설 작성
→ YARA·Sigma 등록
→ 악성·정상 데이터 검증
→ Markdown·HTML 보고서 생성
→ 시뮬레이터 자동 실행
→ VirtualBox 자동화
→ AI Provider
→ 로컬 웹 UI
```

M1 Case Bundle v1 CLI:

```text
workbench bundle export CASE-NNNN OUTPUT.zip
workbench bundle validate BUNDLE.zip
workbench bundle import BUNDLE.zip
```

## 6. Sysmon 처리와 Case 보고서

### Sysmon Event ID 1·11 최소 정규화

Case에 `sysmon` kind로 등록한 단일 XML Event ID 1 또는 11을 Application Service로
정규화할 수 있다. 다음 예시는 저장소의 합성 fixture만 읽으며 실행하지 않는다.
`workspace_root`는 소스 저장소 밖에 생성한 기존 Project 경로이다.

```python
from pathlib import Path

from loader_detection_workbench.artifact.service import ArtifactService
from loader_detection_workbench.sysmon.service import SysmonService

source = Path("tests/fixtures/public/sysmon/process-create.xml")
artifact = ArtifactService(workspace_root).add("CASE-0001", source, "sysmon")
events = SysmonService(workspace_root).normalize(
    "CASE-0001", artifact.artifact_id.display_id
)
assert len(events) == 1
assert events[0].source_artifact_id == artifact.artifact_id
assert events[0].source_record_id == "42"

file_source = source.with_name("file-create.xml")
file_artifact = ArtifactService(workspace_root).add("CASE-0001", file_source, "sysmon")
file_events = SysmonService(workspace_root).normalize(
    "CASE-0001", file_artifact.artifact_id.display_id
)
assert len(file_events) == 1
assert file_events[0].event_id == 11
assert file_events[0].source_record_id == "43"
```

결과는 메모리로 반환하며 DB나 산출물 파일에 저장하지 않는다. ArtifactId와
XML EventRecordID로 원본 record를 추적한다. Case/Artifact 조회는 기존 API를
사용한다. 지원 입력, 필드와 오류는 `docs/05-data-model.md`, 작업 인계와 검증은
`docs/20-sysmon-event11-handoff.md`를 참조한다. 이 정규화 API는 단일 이벤트만 다룬다. `<Events>`
복수 이벤트 XML과 다른 Event ID는 Case Timeline과 Sigma 평가에서 공통 파서로 읽는다. EVTX는
지원하지 않는다.

### Case Timeline 및 Case 보고서(Markdown·HTML)

현재 Project 디렉터리에서 실행한다. 두 명령은 같은 read-only Case timeline
query 결과를 사용한다. 기존 `case show`의 metadata 출력은 유지한다.

```text
workbench case timeline CASE-0001
workbench report build CASE-0001 reports/demo.md
workbench report build CASE-0001 reports/demo.html
```

attached Sysmon Artifact를 모두 정규화하고 timestamp, event_id, Artifact display
ID, EventRecordID 순으로 정렬한다. 문자열 tie-breaker는 사전순이다. 하나라도
손상되면 전체 query가 실패하며 부분 timeline/report를 내보내지 않는다.
Sysmon이 없으면 0건으로 성공하며 closed Case도 읽을 수 있다.

보고서는 UTF-8 Markdown 또는 독립형 HTML이며 기존 파일은 덮어쓰지 않는다. 출력
이름이 `.html`이면 HTML을 만들고 `--format markdown|html`로 바꿀 수 있다. Case 개요,
evidence 수, timeline, 원본 참조와 한계를 항상 포함한다. Case에 기록이 있으면 정적 PE
증거, VM 실행 런, 탐지 가설, 룰 버전과 본문, 검증 결과(분모 포함, development·
evaluation·tuning 분리)를 더한다. 악성 판정은 내리지 않는다. 정상화 이벤트·report
metadata의 DB 저장은 추가하지 않는다.
새 PC에서 합성 fixture로 재현하는 명령과 검증은
`docs/21-case-timeline-report-handoff.md`를 참조한다.

Windows PowerShell 5.1에서 보고서는 `Get-Content .\demo.md -Encoding UTF8`로
읽거나 UTF-8 editor를 사용한다. 기본 `Get-Content`의 표시 문제 때문에 파일의
UTF-8 encoding을 변경하지 않는다.

### VirtualBox guest Sysmon demo helper

이 절은 중간보고(2026-10) 때의 무해한 수집 데모 기록이다. 현재 VM 실행은 12절의 `workbench vm`과
스냅샷 `SYSMON-V2-CLEAN`을 쓴다. 데모 기준은 VirtualBox + Windows 11 x64 + Guest Additions이며
clean snapshot은 `SYSMON-DEMO-CLEAN`이다 (ADR-018). 사용자가 실제 manual E2E 성공을 확인했다.
준비된 **guest 내부**에서 `scripts/vm/Invoke-SysmonDemoCollection.ps1`을 실행하면
고유 marker의 benign child PowerShell/text file과 동일 ProcessGuid/PID의 Event
1/11 쌍을 수집한다. 출력 디렉터리는 새 경로여야 하며 raw XML/metadata는 Git 밖에
둔다. Shared Folder는 선택 사항이다.

2026-10-13 사용자 수동 검증으로 첫 helper 수집의 VM → Workbench E2E가 PASS했다.
두 번째 독립 수집은 guest 출력 단계만 PASS했으며 두 번째 E2E는 미검증이다.
단일 실행 E2E의 기존 차단은 해소됐다. VM lifecycle 자동화는 이후 12절에서 구현했다.
Host 모의 검증과 실제 guest 검증을 구분하며, 환경별 명령과 검증 결과는
[`docs/23-virtualbox-sysmon-export-helper-handoff.md`](docs/23-virtualbox-sysmon-export-helper-handoff.md)를 참조한다.

완료된 benign collection의 **host 처리**는
`scripts/Invoke-SysmonHostDemo.ps1 -CollectionDirectory '<명시한 수집 디렉터리>'`로
자동화할 수 있다. 기본 Workbench 실행 파일은 저장소의 `.venv/Scripts/workbench.exe`다.
원본을 변경하지 않고 저장소 밖의 새 임시 디렉터리로 복사하여 검증한 뒤,
기존 CLI로 Project/Case/Artifact, timeline, Markdown을 생성한다.
실패하면 후속 처리를 중단하고 부분 산출물과 안전한 진단을 보존한다.
입력·출력 데이터 경로의 링크/reparse point는 거부하며 실행 정책을 변경하지 않는다.
합성 fixture/mocked CLI 검증에 더해, Native 종료 코드 수정 후 사용자가 실제 completed
collection으로 Host 자동화 E2E 1회 성공(`success / complete / OK`, exit 0)을 확인했다.
Collection/Project, 안전한 진단, timeline과 필수 섹션 4개를 포함한 Markdown 보고서가
생성됐다. 반복 Host 자동화 E2E는 미검증이며 실제 산출물은 Git 밖에 둔다.

동일한 명시적 collection의 반복 Host 검증은 다음처럼 실행한다. 반복기는 기존 Host
스크립트를 독립 Windows PowerShell process로 최소 2회 실행하고, 각 Project의 full
validation, 원본/복사본/Artifact SHA-256 연결, timeline 재조회, provenance와 보고서의
의미적 일관성을 검사한다. Project/Case/Artifact ID, run 경로와 보고서 생성 시각만
비결정적 값으로 정규화한다. 실패 시 후속 회차를 중단하고 모든 run을 보존한다.

```powershell
powershell.exe -NoProfile -NonInteractive `
  -File .\scripts\Invoke-SysmonHostDemoRepeat.ps1 `
  -CollectionDirectory '<명시한 기존 benign collection>' `
  -OutputParent '<저장소 밖의 기존 로컬 디렉터리>' `
  -Iterations 2
```

공개 합성 Sysmon fixture와 실제 설치된 Workbench CLI를 사용한 독립 Host 반복 2회는
통과했다. 첫 private VM collection 반복 시도는 분석 실행 전 진입점의 빈 script-root
처리 오류로 실패했고, 필수 경로 선검증과 단일 JSON 실패 응답을 추가한 뒤 합성 반복을
다시 통과했다. 이후 사용자가 기존 benign VM collection을 재사용한 독립 Host 처리 2회를
실행했고 `success / complete / OK`와 모든 무결성·일관성 검사를 확인했다. 이는 새로운
Guest 수집이나 서로 다른 collection 2개에 대한 검증이 아니다. 상세 계약과 안전한 증빙
절차는 `docs/23-virtualbox-sysmon-export-helper-handoff.md`를 참조한다.

## 7. 로컬 개발 환경

개발 기준은 CPython 3.12 이상과 uv이다. 저장소 루트에서 다음 명령으로
개발 환경을 구성하고 최소 CLI를 실행한다.

```powershell
uv sync
uv run workbench --help
uv run workbench --version
```

M1 Project workspace는 비어 있거나 존재하지 않는 디렉터리에 생성한다. `show`와
`validate`의 경로를 생략하면 현재 디렉터리를 사용하며 상위 디렉터리는 검색하지
않는다.

```powershell
uv run workbench project create .\workspace --name "Analysis Project"
uv run workbench project show .\workspace
uv run workbench project validate .\workspace
```

일반 `workbench sample` 명령은 현재 Project workspace의 `project.db`를 사용한다.
기존 `.workbench/sample-intake.db`는 자동으로 가져오거나 삭제하지 않는다.

Project workspace 디렉터리에서 Case를 생성하고 관리한다. Case는 Artifact 없이
생성 가능한 분석 컨테이너이며, `closed`는 읽기 전용 상태를 뜻한다. 분석 완료나
Definition of Done 충족 여부를 나타내지 않는다.

```powershell
workbench case create --name "Example" --kind benign
workbench case list
workbench case show CASE-0001
workbench case rename CASE-0001 --name "Renamed"
workbench case close CASE-0001
workbench case reopen CASE-0001
```

이름은 필수이며 공백만 있는 값은 거부한다. `--kind`는 `malware`, `simulator`,
`benign` 중 하나이며 `--description`은 선택 사항이다. 입력 문자열은 자동으로
trim하지 않는다. 자세한 동작과 오류는 `docs/06-cli-and-ui-design.md`를 참조한다.

Case에 로컬 파일을 Artifact로 등록할 수 있다. 개발과 검증에는 benign 임시
파일만 사용한다.

```powershell
workbench case artifact add CASE-0001 .\benign.txt --kind evidence
workbench case artifact list CASE-0001
workbench case artifact detach CASE-0001 ART-000001
```

내용은 SHA-256 기반 `artifacts/sha256/<앞 2자리>/<해시>`에 보존한다. 같은 bytes는
파일 하나를 공유하며, 매 add마다 별도 provenance 행과 Artifact ID를 발급한다.
detach는 Case 연결만 제거하고 행과 bytes를 유지한다. 닫힌 Case에서는 list만
허용한다. kind, 오류, 동시성 및 실패 복구 제한은
`docs/06-cli-and-ui-design.md`의 Issue #10 설명을 참조한다.

Project 검증은 기본적으로 구조와 관계를 검사하며, `--full`을 지정하면 Artifact
파일의 존재·크기·SHA-256과 orphan/staging 경고까지 확인한다. 검증은 읽기 전용이며
자동 복구·migration·cleanup을 수행하지 않는다.

```powershell
workbench project validate .\workspace
workbench project validate .\workspace --full
```

finding이 없으면 기존 `valid` 출력과 exit code 0을 유지한다. warning만 있어도
exit code 0이며 finding을 출력하고, error finding은 exit code 1, workspace를
안전하게 열 수 없는 실행 오류는 exit code 2이다.

설정 파일은 선택 사항이다. 지정하지 않으면 콘솔 로그 레벨 `INFO`를 사용한다.
현재 지원하는 최소 설정은 다음과 같다.

```toml
[workbench]
log_level = "INFO"
```

CLI의 `--log-level`은 설정 파일 값을 덮어쓴다. 전체 로컬 검증은 다음 명령으로
실행한다.

```powershell
uv lock --check
uv run python -m pytest -q
uv run ruff check .
uv run ruff format --check .
uv run python -m mypy src
```

`pytest.exe`·`mypy.exe` 실행이 애플리케이션 제어 정책에 막히는 PC가 있어 `python -m` 형식을 쓴다.

저장소는 소스 코드용이며 분석 프로젝트 작업공간, 실제 샘플 및 원본 분석
로그를 저장하는 위치로 사용하지 않는다.

## 8. SQLite v2와 수동 증거 등록

SQLite v1 Project의 수동 증거 기능 사용 전에는 Project 디렉터리를 별도 위치에
백업하고 명시적으로 v2로 migration한다. 새 Project는 이미 v2이다.

```powershell
workbench project migrate ./workspace --to 2
workbench case evidence add CASE-0001 ./notes.txt --origin "analyst" --type analyst_note --description "review notes"
workbench case evidence list CASE-0001
workbench case evidence show CASE-0001 ART-000001
```

수동 증거는 Open Case에만 등록하며 허용된 텍스트·구조화 확장자와 4 MiB 제한을
적용한다. `ArtifactKind.EVIDENCE` 등록은 검증된 관측 사실이나 Sysmon Observation을
자동 생성하지 않는다. Case Bundle v1은 Artifact와 bytes는 포함하지만 원래 파일명,
출처, 설명, evidence type provenance는 보존하지 않는다. 상세 계약은
`docs/manual-evidence-contract-v2.md`를 참고한다.

## 9. Existing Case Sysmon Collection ingestion

기존 Project 작업공간에서 완료된 무해한 3파일 Collection을 기존 Open Case에
등록한다.

```powershell
workbench case collection import CASE-0001 '<collection-directory>'
```

명령은 세 파일을 모두 검증한 뒤 XML 두 개를 `sysmon`, metadata를 `other`로
저장한다. 재시도에서는 일치하는 Artifact를 재사용하므로 Timeline observation이
중복되지 않는다. SQLite v1/v2를 migration 없이 지원하며 Manual Evidence
provenance를 만들지 않는다. 검증, 오류, 안전 및 rollback 계약은
`docs/sysmon-collection-ingestion-contract.md`를 참고한다.

## 10. 로컬 Flask 플랫폼 UI

기존 v1 또는 v2 Project를 CLI에서 하나 선택해 loopback 전용 UI를 실행한다.

```powershell
workbench ui serve .\workspace --port 8080
```

브라우저에서 `http://127.0.0.1:8080/`(대시보드)를 연다. UI는 Case 목록·상세,
Artifact와 Manual Evidence provenance, 수동 Evidence 등록, Event ID 1·11과 그 밖의 Sysmon
이벤트 Timeline을 제공한다. 메뉴와 Case 작업 공간은 17절을 본다. 수동 등록은 Open v2 Case에서만 가능하며 기존 4 MiB와 확장자
정책을 그대로 사용한다. v1 Project의 조회는 가능하지만 등록 전에 별도 백업 후
명시적인 `project migrate --to 2`가 필요하다.

Case 상세의 **Evidence and detection analysis**(`/cases/<CASE>/analysis`)는 증거 →
가설 → 룰 → 검증 관계 그래프, 가설, 검증 결과, 프로세스·파일 관계 그래프와 VM 실행
런을 읽기 전용으로 보여준다. `/detection`에서 룰, 벤치마크, 검증
실행 목록을 보고, 룰 페이지에서 버전별 결과를 비교한다. 검증 수치는 항상 분모와 함께
표시하고 development·evaluation·tuning 실행을 나눠서 보여준다. 가설·룰·벤치마크·검증의
생성과 수정은 CLI에서만 한다.

서버는 `127.0.0.1`에만 바인딩하고 debug/reloader를 사용하지 않는다. UI에는 원본
증거 다운로드·미리보기와 VM·AI 실행 기능이 없다. 내려받을 수 있는 것은 생성한 보고서와 동결
룰셋뿐이다.
내부 ID와 저장 경로, Sysmon command line 및 실행·대상 경로도 표시하지 않는다.
프로세스·파일 그래프는 경로의 마지막 요소(파일 이름)만 표시한다.
원격 bind, port forwarding 또는 reverse proxy로 노출하지 않는다. 전체 route,
오류 및 보안 계약은 `docs/local-platform-ui-contract.md`를 참조한다.

**연구 평가(Research Evaluation)**: `/research-evaluation`은 공개·자체 룰 비교, 출처 기반 사후 분석과
단계적 분석 정책 시뮬레이션의 저장된 결과를 읽기 전용으로 보여준다(메뉴 탐지와 검증 → 연구 평가, 검증·대시보드에서
링크). 결과는 오프라인에서 만든 Snapshot JSON(`schema_version` 1, 집계만)이며, 로컬 운영자가 UI 시작 시
지정한다. 브라우저에서 파일을 고르거나 경로를 볼 수 없다.

```powershell
workbench ui serve .\workspace --port 8080 --research-snapshot ..\research-snapshot-v1.json
```

Snapshot이 없거나 손상·미지원 schema·다른 Project(내부 ULID 기준)이면 상태만 표시하고 다른 화면은 그대로
동작한다. 생성 명령은 `experiments/ruleset_compare/README.md`의 T5 절을 본다. 실제 Snapshot은 저장소에 넣지 않는다.

## 11. 탐지 가설·YARA/Sigma 룰·벤치마크 검증 (ADR-023)

Project 루트에서 실행한다. 룰 파일은 UTF-8 텍스트이며 최대 256 KiB이다.

```powershell
uv run workbench rule check rule.yml --format sigma      # 컴파일만 확인
uv run workbench rule add rule.yml --format sigma --name "hidden encoded powershell"
uv run workbench rule revise RULE-0001 rule-v2.yml --note "add -nop"
uv run workbench rule freeze RULE-0001                   # 최신 draft 버전 동결
uv run workbench hypothesis add CASE-0001 --title "..." --statement "..." --evidence ART-000002
uv run workbench hypothesis link HYP-0001 RULE-0001
uv run workbench benchmark create --name realworld-v1
uv run workbench benchmark add BMK-0001 CASE-0001 --role dev          # dev|unseen|benign_common|benign_matched
uv run workbench benchmark freeze BMK-0001
uv run workbench validate run RULE-0001 BMK-0001                      # 기본: dev + benign 역할
uv run workbench validate run RULE-0001 BMK-0001 --role unseen        # 동결 룰·동결 벤치마크 필요
uv run workbench validate show RUN-0001
```

- 평가 단위는 Benchmark 구성원 Case이다. YARA는 Case의 `sample` Artifact를, Sigma는 `sysmon`
  Artifact의 모든 이벤트(Event ID 무관)를 평가한다. 대상 Artifact가 없으면 `not_evaluable`이다.
- 결과는 TP·FP·FN·TN을 분모와 함께 출력하고, 각 Case의 매치 근거(YARA 문자열 위치,
  Sigma 매치 EventRecordID)를 저장한다.
- 같은 룰에 대한 두 번째 이후 Unseen 실행은 `tuning`으로 기록되어 최초 평가와 구분된다.
- Sigma는 `product: windows`와 Sysmon 대응 category 또는 `service: sysmon`만 지원한다.
  지원하지 않는 수정자·값 유형은 `UNSUPPORTED_SIGMA_FEATURE`로 실패한다.
- `yara-python`은 Python 3.14용 휠이 없으면 소스 빌드되므로 C 빌드 도구가 필요할 수 있다.
- YARA 정상 비교 파일: `uv run workbench case benign-files CASE-NNNN`이 고정 목록
  `windows-system32-v1`(시스템 바이너리 28개, LOLBin 포함)을 이 PC의 `System32`에서 benign
  Case의 `sample` Artifact로 복사한다. `--list`는 목록만 보여준다. 이미 같은 내용이 있으면
  건너뛰고, 실행하지 않는다. 평가 단위가 Case이므로 이 Case는 FP 분모에 1로 들어간다.

## 12. VM 실행 런과 클린 스냅샷 복원 (ADR-024)

승인한 실행만 분석 VM을 움직인다. 복원 → 격리 재확인 → 실행 → 실행 구간 Sysmon 전체 회수·
해시 검증 → 복원 → Case 등록 순서이며, 복원을 확인하지 못하면 안전 잠금이 다음 실행을 막는다.
상세 절차와 실패 표는 [`docs/25-vm-execution-runbook.md`](docs/25-vm-execution-runbook.md)를 참조한다.

```powershell
uv run workbench vm preflight --profile sample                          # 읽기 전용 점검
uv run workbench vm scenario CASE-0001 --scenario registry-probe --dry-run
uv run workbench vm run CASE-0002 --sample ART-000001 --timeout 180 --approve
uv run workbench vm show VMR-0001
uv run workbench vm status
uv run workbench vm unlock --note "VM verified by hand"
```

- `vm run ... --collect-dropped`(ADR-032)는 샘플 트리가 사용자 `AppData`·`C:\Users\Public`·
  `C:\ProgramData`에 쓴 파일(최대 32개, 합계 64 MiB)을 게스트에서 봉인해 가져와 같은 Case의
  `sample` Artifact로 저장한다. 실패해도 이벤트 수집 결과는 등록된다.
- 게스트 계정은 `WORKBENCH_GUEST_USER`·`WORKBENCH_GUEST_PASSWORD` 환경 변수로만 받는다.
- sample 실행은 NIC 케이블 분리, 공유 폴더 없음, 클립보드·드래그 앤 드롭 비활성화를 요구한다.
- 실제 VM 실행 기록(2026-11-24 기준, VMR-0001~0036): 36회 중 22회 성공(실제 샘플 17회, 정상
  시나리오 5회). 실패 14회에는 초기 설정 문제와 샘플 실행 실패가 포함된다.

## 13. AI 분석 보조 (ADR-026·027·031·033)

AI 분석 보조는 선택 기능이다. 쓰지 않아도 나머지 기능은 그대로 동작한다. 기본 Provider는 이 PC
안에서만 도는 `offline-template`이며, 언어 모델이 아니라 고정 템플릿이다. API 키와 네트워크 없이
전체 흐름을 동작시키기 위한 것이다. 외부 Provider는 OpenAI·DeepSeek·Gemini 3종이고 기본으로
꺼져 있어, 아래 조건을 모두 갖추지 않으면 호출 전에 거부된다.

```text
workbench ai providers
workbench ai preview CASE-0001          # Provider에 전달될 입력만 출력, 호출 없음
workbench ai analyze CASE-0001          # 제안을 pending 상태로 저장
workbench ai show AIA-0001
workbench ai accept AIA-0001 2 --note "부모 프로세스 확인"
workbench ai reject AIA-0001 1
workbench ai list --case CASE-0001
workbench ai compare CASE-0001         # 같은 입력의 Provider별 분석 비교(W8)
```

- Provider 입력은 구조 요약(`structural`)뿐이다. 개수, 종류, API·파일 **이름**, 표시
  ID만 담고 샘플 바이트, 원본 로그, 추출 문자열, 지표 값, 명령줄, 디렉터리 경로, 해시,
  Case 이름 같은 자유 서술은 담지 않는다. 입력은 SHA-256과 함께 저장된다.
  프로세스 이미지가 이 Case의 sample이나 등록된 Project 샘플과 같은 파일이면(Sysmon이 기록한
  SHA-256 비교) 해시 대신 그 표시 ID만 `same_file_as`로 담는다(digest v2).
- 제안(요약 1개, 가설 후보, 검토 항목)은 관측 사실이 아니다. 별도 테이블에 저장하고
  보고서와 UI에서 추론임을 표시한다.
- 제안은 사람이 수락하기 전에는 아무것도 바꾸지 않는다. 가설 후보를 `ai accept`하면
  `proposed` 상태의 Detection Hypothesis가 만들어진다. 가설의 상태 판단과 룰 채택은
  계속 사람이 한다.

### 단계별 의견 (ADR-031)

```text
workbench ai analyze CASE-0001 --stage collection     # 수집·분석 중
workbench ai analyze CASE-0001 --stage synthesis      # 확정 증거가 생긴 뒤
workbench ai analyze CASE-0001 --stage collection --provider a,b,c   # 같은 입력으로 여러 Provider
workbench finding adopt AIA-0002 1                    # 제안을 draft 확정 사항으로 옮김
```

- `collection`: 가설 후보(`hypothesis_candidate`), 증거 연결 근거(`evidence_link`, 인용 2개
  이상), 추가 분석 지점(`next_step`).
- `synthesis`: 주요 가설과 근거(`key_hypothesis`), 작동 원리(`mechanism`). 입력에 Case의 확정
  사항이 들어가며(`structural+findings`), 확정 증거가 하나도 없으면 거부한다.
- 모든 단계 의견은 Workbench ID(Artifact, 확정 사항)를 인용해야 하고, 없는 ID를 인용하거나
  링크·실행 지시를 담으면 분석 전체를 버린다. `--stage` 없이 실행하면 기존 ADR-026 종류를
  만든다.
- 가설형 제안과 `mechanism`은 `finding adopt`로 draft 확정 사항이 되고, 분석가가 고쳐
  확정해야 보고서 본문에 들어간다. 증거 연결과 추가 분석 지점은 참고 의견이다.

### 외부 Provider: OpenAI, DeepSeek, Gemini (ADR-031)

외부 호출은 기본으로 꺼져 있다. 다음 세 가지가 모두 있어야 호출한다.

1. 설정 파일(`--config`)의 `[ai] allow_network = true`
2. 환경 변수의 API 키: `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`
3. 명령의 `--allow-network`

```toml
# workbench.toml (저장소에 넣지 않는다)
[ai]
allow_network = true
[ai.models]          # 선택. 기본값: gpt-5-mini, deepseek-flash, gemini-3.8-flash
openai = "gpt-5-mini"
```

```text
uv run workbench --config workbench.toml ai providers
uv run workbench ai preview CASE-0001 --stage collection        # 보낼 입력 확인
uv run workbench --config workbench.toml ai analyze CASE-0001 --stage collection --provider openai,deepseek,gemini --allow-network
```

- 보내는 것은 `ai preview`가 보여주는 구조 요약뿐이다(`synthesis`는 확정 사항 문장 포함).
  명령줄·경로·사용자 이름·해시·추출 문자열·샘플·원본 로그는 보내지 않는다.
- 읽기용 한국어 번역(ADR-033): `ai translate AIA-NNNN|CASE-NNNN --allow-network`(기본
  DeepSeek)는 저장된 의견의 제목·본문만 보내 번역을 저장한다. Workbench ID가 하나라도 바뀌면
  거부한다. 작업 공간 AI 탭에서 `KO` 표시가 있는 의견에 마우스를 올리면 번역이 뜬다. 비교·
  채택·보고서는 영어 원문만 쓴다.
- 접속 대상은 세 API 호스트로 고정된 HTTPS다. 키는 환경 변수에서만 읽고 저장·출력하지 않는다.
- 응답은 단계별 JSON 형식으로 받고 오프라인 Provider와 같은 검증을 거친다. 형식이 틀리거나
  없는 ID를 인용하면 아무것도 저장하지 않는다. 외부 Provider는 `--stage`가 있어야 한다.
- Gemini 무료 등급은 보낸 내용이 Google 제품 개선에 쓰일 수 있고, DeepSeek은 중국에서
  처리된다.
- Case에 없는 Artifact를 인용하는 등 계약을 벗어난 Provider 출력은 전체를 거부하고
  저장하지 않는다.
- `ai compare`는 같은 입력(SHA-256)을 받은 Provider별 분석을 공통 의견과 개별 의견으로
  나눈다. Provider를 호출하지 않는다. 같은 의견인지는 겹치는 인용과 행위 주제(네트워크,
  실행·드롭, 레지스트리 등)로 정하는 휴리스틱이다(ADR-027). 보고서에도 같은 비교 표가 붙는다.

## 14. 무해한 시뮬레이터 (ADR-028)

sample 실행 경로를 실제 악성 샘플 없이 확인하기 위한 무해한 실행 파일이다. 소스는
`tools/simulator/WorkbenchSimulator.cs`이고, Windows에 기본으로 있는 .NET Framework 4.x
C# 컴파일러로 빌드한다. 실행 파일은 `build/simulator/`에 생기며 커밋하지 않는다.

```text
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\simulator\Build-WorkbenchSimulator.ps1
uv run workbench case create --name "simulator" --kind simulator
uv run workbench case artifact add --kind sample CASE-0002 build\simulator\workbench-simulator.exe
uv run workbench vm run CASE-0002 --sample ART-NNNNNN --approve
```

- 기본 프로필 `loader-like`: `%TEMP%` 파일 드롭, HKCU Run 값 쓰기, 자식 `cmd.exe`,
  `.invalid` 이름 조회, TEST-NET-1(192.0.2.1) 연결 시도. 종료 전에 모두 되돌린다.
- **호스트에서 실행하지 않는다.** 분석 VM에서 승인 후 `vm run`으로만 실행한다.
- 리허설용 YARA·Sigma 룰은 `tools/simulator/rules/`에 있다(최종 채택 룰 아님).

## 15. 정적 보고서 사이트 (ADR-029)

```text
uv run workbench report site site
```

Project의 모든 Case 보고서, 정량 목표와 검증 요약(`index.html`), 룰 버전·검증(`rules.html`)을
새 디렉터리에 독립형 HTML로 만든다. 사용자 이름·호스트 이름·SID는 자동으로 가리지만 패턴
기반이므로 공유 전에 직접 확인한다. 이 명령은 아무것도 공개하지 않는다. 로컬 분석용
`report build`는 원본 그대로 둔다.

## 16. 실제 샘플 등록: 봉인 저장과 암호 ZIP (ADR-030)

```text
uv run workbench sample add <ZIP> --zip --source MalwareBazaar --source-reference <URL>
uv run workbench case artifact import-zip CASE-0001 <ZIP>
```

MalwareBazaar 같은 출처의 비밀번호 ZIP(기본 `infected`, AES 지원)을 디스크에 풀지 않고
메모리에서 읽는다. `sample` Artifact는 항상 봉인된 형태(`LDWSEAL1` 헤더 + 공개 키스트림
XOR)로 저장되므로 원본 바이트가 호스트 디스크에 남지 않는다. 암호화가 아니라 백신 격리와
실수 실행을 막는 장치다. 해시·검증·YARA·보고서는 원본 기준으로 동작하고, VM 실행 때는 게스트
스크립트가 VM 안에서 봉인을 푼다. 확보 절차는 `docs/26-sample-acquisition-guide.md`를 본다.

## 17. 확정 사항과 확정 기반 보고서 (ADR-031)

```text
uv run workbench finding add CASE-0001 --kind evidence --text "무엇을 보여주는가" --evidence ART-000002:11
uv run workbench finding add CASE-0001 --kind hypothesis --title "가설" --text "서술" --verdict supported
uv run workbench finding add CASE-0001 --kind link --text "근거" --ref FND-0001 --ref FND-0002
uv run workbench finding confirm FND-0001 --note "검토함"
uv run workbench finding list CASE-0001 --state confirmed
uv run workbench finding adopt AIA-0001 2      # AI 가설 제안으로 초안 시작
```

보고서 본문은 분석가가 확정한 항목만으로 만든다. 종류는 가설(판정 포함), 증거(Artifact나
이벤트 인용), 연결 근거(가설 1개와 증거), 작동 원리(증거 인용)다. 고치면 초안으로 돌아가고,
다른 확정 항목이 인용하는 동안에는 고치거나 취소할 수 없다. 모든 변경은 기록으로 남는다.
수집 기록과 계산 결과는 보고서 부록 A, AI 의견은 부록 B에만 나온다. 부록 A의 Sigma 룰
항목에는 룰 `tags`의 ATT&CK 전술·기법(`attack.<전술>`, `attack.tNNNN[.NNN]`)이 표시된다.

### 화면 구성 (2026-11-19 개편, 한국어 UI)

왼쪽 메뉴와 상단 ID 검색(`/` 키, `CASE-`·`ART-`·`ART-…#레코드`·`FND-`·`RULE-`·`RUN-`·`BMK-`·
`VMR-`·`AIA-`·`SMP-`)으로 이동한다. 쓰기는 수동 Evidence 등록(10절)과 작업 공간의 소견 양식·AI
제안 채택뿐이고, 나머지 화면은 읽기 전용이다.

| 메뉴 | 주소 | 내용 |
|---|---|---|
| 대시보드 | `/` | 진행 지표 6개, dev Case 진행 단계, 다음에 할 일, 최근 활동 |
| 샘플 분석 | `/samples` | 역할(dev·추가 dev·eval·정상)별 Case 목록과 단계별 상태. eval은 열지 않음 |
| 탐지 룰 | `/rules` | 형식 필터, 동결 여부, ATT&CK, 악성 탐지·정상 오탐 Case 수, 동결 룰 zip |
| 검증 | `/validation` | 벤치마크별 룰 × Case 결과 표(최근 런) |
| 산출물 | `/outputs` | Case 보고서 상태, 동결 룰셋(`/outputs/frozen-rules.zip`), 보고서 사이트 안내 |
| 환경 구성 | `/environment` | VM·스냅숏·안전 잠금, 수집 설정, AI Provider 키 유무(값은 숨김) |

기존 `/cases`, `/detection`, `/cases/<CASE>/analysis`, 타임라인, Artifact·룰·검증 런 상세 화면은
그대로 두고 메뉴에서 연결한다. 페이지에는 같은 출처의 `static/workbench.js` 하나만 있고(인라인
스크립트·인라인 스타일 없음, CSP 그대로), JavaScript가 꺼져 있어도 모든 링크가 동작한다.

### Case 작업 공간 UI

`/cases/CASE-0001/workspace`는 섹션(왼쪽) · 내용(가운데) · 상세 패널(오른쪽) 3단이다.
본문의 ID를 누르면 상세 패널에 Sysmon 이벤트(파일 이름만, 명령줄·경로 없음), Artifact 정적
요약, 소견, 룰, VM 실행이 열리고 "인용한 소견"이 함께 보인다.

- **개요:** 진행 단계, VM 실행, 타임라인·분석·Case 정보 바로가기.
- **증거:** 샘플 / 정적 분석 / VM 실행(Sysmon) / 회수한 파일로 묶은 Artifact. 항목에서 바로 증거
  소견 초안을 만든다(이벤트 인용 가능).
- **프로세스 흐름:** Sysmon 프로세스·파일 그래프("same file as" 표시 포함).
- **AI 의견:** 단계별 Provider 최신 분석을 공통 의견 → 개별 의견 순으로 보여준다. 번역이 있으면
  한국어가 기본이고 영어 원문은 토글로 본다. 가설형 제안과 작동 원리는 "초안으로 채택".
- **소견 검토:** 증거 → 가설 → 연결 → 작동 원리 순서의 대기열. 인용한 소견이 아직 확정 전이면
  "먼저 확정"으로 표시한다. 확정, 수정(다시 초안), 취소(사유 필수), 변경 기록, 새 가설·연결·
  작동 원리 초안.
- **보고서:** 확정 소견 기반 보고서 미리보기와 HTML·Markdown 내려받기.

쓰기 동작은 모두 CSRF 토큰과 같은 출처 검사를 거치고, 닫힌 Case에서는 숨겨진다.
