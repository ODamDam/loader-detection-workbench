# 공개·자체 탐지 룰 비교 (T2)

기존 분석 Project에 저장된 증거(봉인 sample, VM 회수 파일, Sysmon XML)에 공개 YARA·Sigma 룰과 자체 동결 룰을
같은 조건으로 적용하고, Case 단위 탐지 범위와 자체 룰의 추가 기여를 집계한다.

이 도구가 만드는 결과는 **기존 데이터에 대한 사후 비교**이며 새 독립 Unseen 평가가 아니다. 기존 Benchmark,
Validation Run(BMK-0004, RUN-0034~0043, RUN-0052·0053 포함), 룰, 확정 소견, 보고서는 바꾸지 않는다.

## 안전 경계

- 분석 Project DB는 SQLite `mode=ro` + `PRAGMA query_only`로만 연다. Artifact는 기존
  `ArtifactStore.read_verified`로 메모리에서만 읽는다(크기 제한, SHA-256 확인, 봉인 해제는 메모리에서).
- 샘플을 실행하지 않는다. VM, 외부 네트워크, LLM은 사용하지 않는다.
- 출력 디렉터리는 새로 만들며, 분석 Project·이 저장소·공개 룰 디렉터리 안은 거부한다.
- 결과에는 공개 룰 원문과 샘플 내용이 들어가지 않는다(룰 이름, 경로, 해시, Artifact·레코드 ID만).

## 재사용과 신규 구현

| 재사용(수정 없음) | 신규(`src/`) |
|---|---|
| `detection.yara_engine.compile_rule`·`scan` | `rc_project.py` 읽기 전용 Project 조회, 증거 출처 분류 |
| `detection.sigma_engine.compile_rule`·`matches` | `rc_engine.py` 비교 상태 판정, 필드·로그 유형 가용성 |
| `sysmon.records.parse_sysmon_records` | `rc_manifest.py` 선정 기준 v1, manifest 동결·검증 |
| `artifact.store.ArtifactStore.read_verified` | `rc_summary.py` 평가군 집계, 추가 기여, 재현성 |
| | `rc_report.py` Markdown 요약, `compare_rulesets.py` 명령 |

## 실행

Python은 이 저장소의 `.venv`를 쓴다(새 dependency 없음). PowerShell 예:

```powershell
$R = "$env:USERPROFILE\source\repos"
.\.venv\Scripts\python.exe experiments\ruleset_compare\src\compare_rulesets.py freeze --rules-root "$R\workbench-public-rules" --project "$R\workbench-eval" --output "$R\workbench-public-rules\frozen\ruleset-manifest-v1.json"
.\.venv\Scripts\python.exe experiments\ruleset_compare\src\compare_rulesets.py run --manifest "$R\workbench-public-rules\frozen\ruleset-manifest-v1.json" --rules-root "$R\workbench-public-rules" --project "$R\workbench-eval" --output "$R\workbench-ruleset-compare\full-v1"
```

- `freeze`: 고정 커밋 확인(`.git` 파일만 읽음) → 선정 기준 적용 → `ruleset-manifest-v1.json`과
  `.sha256`을 한 번만 쓴다(덮어쓰기 거부). 이미 동결되어 있으면 다시 실행하지 않는다.
- `run`: manifest 해시, 공개 룰 파일 해시, 자체 룰 내용 해시를 모두 대조한 뒤 평가한다. 다르면 중단한다.
  - `--group`(기본: `public_yara_family`, `public_sigma`, `own_yara`, `own_sigma`). 광범위 세트는
    `--group public_yara_broad`를 함께 준다.
  - `--case CASE-NNNN`(반복), `--rule-limit N`: 소규모 검증용. 이때 `run.json`의 `partial_run`이 참이다.
- `summarize --manifest ... --run DIR`: 평가를 다시 하지 않고 `summary.*`만 다시 만든다.

테스트: `.\.venv\Scripts\python.exe -m pytest experiments\ruleset_compare\tests`

## 상태 의미

| 상태 | 의미 |
|---|---|
| `MATCH` | 룰이 Case 증거에 매치 |
| `NO_MATCH` | 필요한 증거·로그 유형·필드를 모두 읽고 매치 없음 |
| `NOT_EVALUABLE` | 증거 종류 없음(sample/sysmon), 룰의 Event ID 레코드 없음, 또는 룰이 요구하는 필드가 전혀 기록되지 않음 |
| `PARTIAL` | 매치 없음, 그러나 일부 증거를 읽지 못했거나 OR 조건의 일부 필드가 기록되지 않음 |
| `UNSUPPORTED` | 엔진이 룰 문법을 미지원(`UNSUPPORTED_SIGMA_FEATURE`) |
| `ERROR` | 컴파일 실패, 검사 실패·시간 초과, 또는 모든 증거를 읽지 못함 |

"요구 필드"는 NOT 아래가 아니고 null·exists 검사가 아닌 필드 조건의 필드이다. 매칭 판정은 기존 엔진 그대로이며,
이 분류는 미탐과 평가 불가를 구분하기 위해서만 쓴다.

Case 단위 상태(평가군별): 룰 하나라도 `MATCH`면 `MATCH`. 아니면 `NO_MATCH` 룰이 하나라도 있으면 `NO_MATCH`,
`PARTIAL`만 있으면 `PARTIAL`, 평가된 룰이 없으면 `NOT_EVALUABLE`(또는 `ERROR`·`UNSUPPORTED`).

## 증거 출처와 보기

| origin | 판정 | stage |
|---|---|---|
| `input` | Case의 첫 sample 중 `candidate_samples` SHA-256과 같은 파일 | intake |
| `vm_collected` | VM 실행 메타데이터(`execution-run.json`)의 회수 파일 목록에 있음 | dynamic |
| `benign_reference` | 정상 Case에 등록된 비교 파일 | reference |
| `other_sample` | 위에 해당하지 않는 sample | intake |
| `sysmon` | Sysmon XML. `execution_runs.sysmon_artifact_id`로 VM 실행과 연결 | dynamic |

보기: `any`(YARA+Sigma), `yara_all`(모든 sample), `yara_input`(VM 실행 전에 있는 파일만: input·benign_reference
— 최초 분석 시나리오), `sigma`. `yara_all`과 `sigma`는 저장된 동적 증거를 다시 쓰는 시나리오이다.

## 데이터 분류

`candidate_samples.assigned_dataset_role`로 정한다: `malware_dev` → `dev_detailed`(상세 분석·개발군),
`unassigned` → `dev_extra`(추가 개발·검증군), `malware_eval` → `unseen`(기존 Unseen 평가군), Case kind `benign` →
`benign`(정상 비교군). 집계는 군별과 `all`로 낸다.

## 출력 (`--output` 디렉터리)

| 파일 | 내용 |
|---|---|
| `run.json` | 시각, 전체 시간, Case별 증거 적재 시간, manifest·DB SHA-256, 엔진, 대상 그룹·Case, `partial_run` |
| `cases.json` | Case, 분류, 패밀리, 증거(ID·origin·stage·VM 실행·생성 시각·해시), VM 실행 목록, LLM 분석 ID |
| `rules.json` | 룰 키·출처·경로·파일/내용 해시·룰 이름·그룹·Sigma 메타·post_hoc, 컴파일 상태·시간·요구 필드 |
| `results.jsonl` | 룰×Case 1행: 상태, 사유, YARA 검사·매치 Artifact와 룰 이름, Sigma 관련 레코드 수·매치 레코드(최대 200)·누락 필드, 검사 시간 |
| `reproduction.json` | 자체 룰 결과와 같은 룰 버전의 최신 저장 Run 결과 비교(`same`/`stricter_status`/`different`) |
| `summary.json`, `summary.md` | 평가군 크기, Case 상태(평가군×보기×Case), 군별 커버리지, 추가 기여, 정상군 매칭(검토 전), 자체 룰만 식별한 증거, 시간 |

추가 기여(`B_vs_A` 등, 정상군 제외): `both`, `public_only`, `own_only_confirmed`(공개 평가군이 `NO_MATCH`),
`own_only_unconfirmed`(공개 평가군이 평가 불가·부분·오류라 미탐을 확정할 수 없음), `neither_evaluated`,
`neither_incomplete`. 통합 평가군의 시간은 구성 요소 시간의 합이며 측정값이 아니다.

## 알려진 한계

- Sigma 필드 매핑 pipeline이 없다. SigmaHQ 필드명이 Sysmon EventData 이름과 같다는 전제이다.
- 수집 설정의 한계: Sysmon Event 7은 서명 없는 모듈만, 분석 VM은 네트워크가 분리되어 있다. 이 때문에 생긴
  미탐은 레코드가 일부라도 있으면 `NO_MATCH`로 남는다(로그 유형 자체가 없을 때만 `NOT_EVALUABLE`).
- 공개 룰의 개발 데이터에 이 실험 샘플이 포함됐는지 확인할 수 없다.
- 해시 목록이 큰 Sigma 룰(예: 취약 드라이버 목록)은 기존 엔진의 정규식 캐시(4,096개)를 넘어 느리다.
