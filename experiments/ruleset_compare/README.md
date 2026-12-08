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
- `posthoc --manifest ... --project ... --run DIR [--run DIR ...] --output NEW`: 사후 출처 분석(아래). 저장된
  결과를 합칠 뿐 다시 평가하지 않는다. 입력 Run 디렉터리는 읽기만 하고 파일 해시를 `posthoc.json`에 남긴다.
- `policy --manifest ... --project ... --run DIR ... --posthoc DIR ... --output NEW`: 단계적 분석 정책 시뮬레이션
  (아래). 저장된 결과와 기록만 읽는다.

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
— 최초 분석 시나리오), `yara_collected`(VM 실행 뒤 회수 파일만), `sigma`. `yara_all`과 `sigma`는 저장된 동적 증거를 다시 쓰는 시나리오이다.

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

## 사후 출처 분석 (T3, post-hoc)

full-v1 결과를 읽은 **뒤에** 추가한 분석이다. 모든 출력에 이 사실(`note`)을 적고, 원시 결과·상태값·선정
기준·manifest·엔진 매칭 의미는 바꾸지 않는다. 원시 집계(`summary-raw.*`)와 출처 집계(`summary-provenance.*`)를
따로 쓴다. 트리 밖 매칭을 정상으로 선언하거나 정상군 매칭을 제거하지 않는다(오탐 감소 주장 아님).

Sigma 매치 레코드마다 기존 `sysmon.relations`(`build_process_relations` → `sample_related_keys`)로 판정한다.
표시용 프로세스 상한(`MAX_PROCESSES`)은 분석 중에만 풀어 모든 노드를 쓴다. 공개·자체 룰에 같은 기준을 쓴다.

| 분류 | 의미 |
|---|---|
| `SAMPLE_RELATED` | 레코드 프로세스가 샘플 트리(`target-*.exe`, 자식, 드롭 사본)에 있음 |
| `NON_SAMPLE_TREE` | 샘플 트리는 식별됐고 레코드 프로세스는 그 밖. 하위 분류와 근거를 남김: `workbench_runner`(기존 runner 표시), `windows_image_path`(`C:\Windows\` 아래 이미지), `other_process` |
| `UNKNOWN` | 샘플 트리 미식별, ProcessGuid 없음, 레코드 미발견, 또는 매치 레코드가 200개 상한에서 잘림(샘플 관련 레코드가 없을 때) |
| `NOT_APPLICABLE` | 프로세스 주체가 없는 이벤트(4, 6, 16, 255), YARA 파일 매치, 정상군 Case |

Case 단위(Sigma): `SAMPLE_MATCH`(샘플 관련 매치 룰 하나 이상), `UNCERTAIN`(UNKNOWN 매치만 남음),
`NON_SAMPLE_ONLY`(트리 밖 매치만), 정상군은 `BENIGN_RAW_MATCH`로 원시 매치를 그대로 둔다. 기여 비교에서
`own_only_confirmed`는 공개 평가군이 자체 룰이 매치한 모든 엔진에서 확인된 미탐(원시 `NO_MATCH` 또는 트리 밖
매치만)일 때, 공개 쪽이 불확실하면 `own_only_uncertain`이다.

여러 Run을 합칠 때(예: full-v1 + 광범위 YARA) 같은 (룰, Case) 쌍은 먼저 준 Run의 결과를 쓰고, 상태가 다른
쌍은 `conflicting_pairs`로 남긴다. 출력: `posthoc.json`(메타·입력 해시), `summary-raw.json/.md`,
`provenance.jsonl`(매치 결과별 레코드 분류, YARA는 증거 origin·stage), `summary-provenance.json/.md`.

## 단계적 분석 정책 시뮬레이션 (T4, 오프라인)

저장된 비교 결과·사후 출처 분석·분석 Project 기록만으로, 입력 파일 정적 검사를 분석 앞단에 두었다면 어떤 Case가
VM·LLM 검토 후보가 되었을지와 그때 확보하지 못했을 증거를 집계한다. VM 실행·LLM 호출을 생략·실행·변경하지 않는다.
정적 매칭은 악성 확정이나 분석 생략의 충분조건이 아니다.

| 시나리오 | 대상 | 룰 |
|---|---|---|
| `S1` 신규 입력 | Unseen + 정상 비교군 | 첫 Unseen Case 등록 전에 동결된 자체 YARA만. 공개 룰은 모든 Case 이후 확보 → 사후 비교로 표시 |
| `S2` 기존 데이터 재분석 | 전체 22 Case | 현재 동결 룰. 룰 개발에 쓴 Case(개발 Benchmark 소속)는 독립 평가가 아님을 표시 |

| 정책 | 내용 |
|---|---|
| `P0` | 저장된 VM 실행·LLM 분석 기록 그대로(기준선) |
| `P1_family`, `P1_broad` | 공개 패밀리 / 광범위 Elastic YARA를 입력 파일에만 적용 |
| `P2` | 공개(패밀리·광범위)·자체 YARA를 입력 파일에 적용, S2에서는 기존 기록을 재사용 후보로 |

- 정적 검사는 `yara_input` 보기(VM 실행 전 파일)만 쓴다. VM 회수 파일의 YARA 매칭이나 Sigma 매칭은 정적 후보가
  되지 않는다. 룰별 정적 결과는 저장된 A·A_plus·B·B_initial 상태와 같은지 실행 전에 대조한다.
- Case 분류: `STATIC_MATCH`, `RECORD_REUSE`(S2 P2, 성공한 VM 실행 기록이 있음; 재사용 충분성은 `unverified`),
  `ADDITIONAL_ANALYSIS`, `NOT_EVALUABLE`(입력 파일 없음). VM 검토 후보는 악성 Case의 앞의 두 분류이다. 정상
  비교군 매칭과 평가 불가는 그대로 따로 둔다.
- VM 자원: 후보 Case에 연결된 저장 실행을 실행 ID로 한 번씩만 센 **가상 상한**(성공·실패 시간 분리)이다. 생략
  결정 기록이 없으므로 `verified_savings`는 항상 `unverified`, 0이다.
- LLM: 분석 ID, 호출 시각, 호출 당시 입력에 VM 증거(Sysmon)가 있었는지, 번역 요청 수(`request_sha256` 기준). 토큰·
  비용 필드가 없어 비용은 `not_recorded`.
- 증거 누락 위험(악성 Case): 성공 실행, 회수 파일, Sysmon 레코드와 샘플 관련 레코드(`sample_related_keys`), Sigma
  원시·샘플 관련 상태, 회수 파일 YARA 상태, 확정 소견의 의존성, VM 증거를 입력으로 쓴 LLM 분석. 소견 의존성은 기록된
  연결만 따른다: 증거 소견은 인용 Artifact 단계(`static_only`·`dynamic_only`·`mixed`), 연결·메커니즘 소견은 인용
  소견(`derived_static`·`derived_dynamic`), 연결이 없으면 `undetermined`(중요도 점수를 만들지 않음). S1에서는 생략 시
  확보하지 못했을 증거, S2에서는 이미 저장된 증거가 남고 재실행으로 새로 얻을 증거만 잃는다는 뜻이다.
- 검사 비용: (룰 파일, Case)별 YARA 평가 시간 합. 회수 파일이 있는 Case는 그 시간이 회수 파일 검사를 포함한다.

출력: `simulation.json`(조건, 입력 디렉터리 파일 해시, DB·manifest 해시, 도구 커밋, 무결성 점검 목록, 실행 후 입력
불변 여부), `case-decisions.jsonl`(시나리오×Case 판정과 근거·미확정 사유), `summary.json`(`schema_version` 1:
`scenarios.{S1,S2}.policies.{P0,P1_family,P1_broad,P2}`의 군별 분류, VM 상한, 검증 절감, LLM, 증거 누락 위험,
정상군, 검사 비용; `rule_timing`, `counts_semantics`, `denominators`, `limitations`), `summary.md`.

## 연구 평가 Snapshot과 UI (T5)

검증된 T3·T4 산출물에서 UI용 Snapshot(`schema_version` 1, 집계만)을 만든다. 입력 산출물·DB를 다시 해시해
정책 시뮬레이션 입력과 같은지, manifest·DB 해시와 사후 분석 병합 충돌이 없는지 확인한 뒤 쓴다. 출력은 Project·
저장소·입력 디렉터리 밖이어야 하며 이미 있으면 거부한다. 경로 형태 값이나 `sources` 밖의 64자리 16진수 값이 있으면
쓰지 않는다. Snapshot은 저장소에 넣지 않는다.

```powershell
$O = "..\workbench-ruleset-compare"
.venv\Scripts\python.exe experiments\ruleset_compare\src\compare_rulesets.py snapshot `
  --manifest ..\workbench-public-rules\frozen\ruleset-manifest-v1.json --project ..\workbench-eval `
  --run $O\full-v1 --run $O\full-v1-broad --posthoc $O\posthoc-v1-base --posthoc $O\posthoc-v1-broad `
  --policy $O\policy-simulation-v1 --output $O\research-snapshot-v1.json
uv run workbench ui serve ..\workbench-eval --port 8080 --research-snapshot $O\research-snapshot-v1.json
```

브라우저에서 `http://127.0.0.1:8080/research-evaluation`을 연다(호스트는 `127.0.0.1`만 허용). 실제 산출물과
Snapshot 수치 대조:
`$env:RC_REAL_OUTPUTS = $O; .venv\Scripts\python.exe -m pytest experiments\ruleset_compare\tests -k real_snapshot`.

## 알려진 한계

- Sigma 필드 매핑 pipeline이 없다. SigmaHQ 필드명이 Sysmon EventData 이름과 같다는 전제이다.
- 수집 설정의 한계: Sysmon Event 7은 서명 없는 모듈만, 분석 VM은 네트워크가 분리되어 있다. 이 때문에 생긴
  미탐은 레코드가 일부라도 있으면 `NO_MATCH`로 남는다(로그 유형 자체가 없을 때만 `NOT_EVALUABLE`).
- 공개 룰의 개발 데이터에 이 실험 샘플이 포함됐는지 확인할 수 없다.
- 해시 목록이 큰 Sigma 룰(예: 취약 드라이버 목록)은 기존 엔진의 정규식 캐시(4,096개)를 넘어 느리다.
