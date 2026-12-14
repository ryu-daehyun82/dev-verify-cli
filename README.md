# dev-verify-cli v1.3

[![CI](https://github.com/ryu-daehyun82/dev-verify-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/ryu-daehyun82/dev-verify-cli/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**한국어** | [English](README.en.md)

Python 3.11 표준 라이브러리로 구현한 로컬 개발검증 CLI다. 후보 파일, 동결 오라클,
실제 pytest 관측과 승인 근거를 해시로 묶어 SQLite에 보관한다. 검증 실행에는 pytest가 설치된 Python이 필요하다.
소스 디렉터리에서도 실행할 수 있으며 검증 과정에 네트워크 연결은 필요하지 않다.

## 왜 필요한가

테스트의 녹색 결과만으로는 어떤 후보와 오라클을 검사했는지, 실패 기록이 남아 있는지,
승인이 지금 파일에도 유효한지 알기 어렵다. 이 CLI는 후보·오라클 해시와 실제 실행 관측을
로컬 원장에 연결해 PASS/FAIL/HOLD와 승인 근거를 확인한다.

## 설치

Python 3.11 이상이 필요하다. 저장소 루트에서 실행한다.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -e ".[dev]"
```

런타임 코어는 표준 라이브러리만 사용한다. 검증 대상 테스트를 실행할 인터프리터에는
pytest 및 대상 프로젝트의 의존성이 설치되어 있어야 한다.

## 빠른 시작

```bash
python -m dev_verify --help
mkdir -p out/candidate
python -m dev_verify init --repo out/candidate --json
python -m dev_verify snapshot --repo out/candidate --json
```

다음은 오라클을 준비한 후보 저장소에서 사용하는 전체 흐름이다. `CHANGE_ID`와
`APPROVAL_ID`는 앞 명령의 출력값으로 바꾼다.

## 검증 흐름

```bash
PYTHON=python
REPO="<후보 저장소 경로>"

"$PYTHON" -m dev_verify init --repo "$REPO" --json
"$PYTHON" -m dev_verify snapshot --repo "$REPO" --json
"$PYTHON" -m dev_verify change create --repo "$REPO" \
  --title '수정 목적' --risk R2 --allow 'src/*' 'tests/*' --protect 'src/security/*' --json
# 위 출력의 change_id를 사용한다. 오라클 파일은 스냅샷 전에 준비한다.
CHANGE_ID=출력된_change_id
"$PYTHON" -m dev_verify oracle freeze --repo "$REPO" --change-id "$CHANGE_ID" \
  --test tests/test_requirement.py --frozen-by reviewer --role verifier --origin PRE_IMPL --json
# 허용된 구현 파일을 수정한 다음 실행한다.
"$PYTHON" -m dev_verify verify --repo "$REPO" --change-id "$CHANGE_ID" \
  --phase RUNTIME --python "$PYTHON" --json
"$PYTHON" -m dev_verify approve --repo "$REPO" --change-id "$CHANGE_ID" \
  --approver reviewer --scope '변경 승인' --json
APPROVAL_ID=출력된_approval_id
"$PYTHON" -m dev_verify verify-approval --repo "$REPO" \
  --change-id "$CHANGE_ID" --approval-id "$APPROVAL_ID" --json

"$PYTHON" -m dev_verify adr add --repo "$REPO" --change-id "$CHANGE_ID" \
  --question '저장소 선택?' --choice SQLite --rationale '로컬 MVP' --json
"$PYTHON" -m dev_verify adr list --repo "$REPO" --change-id "$CHANGE_ID" --json
```

명령군은 `init`, `snapshot`, `change create`, `oracle freeze`, `verify`, `approve`,
`verify-approval`, `adr add`, `adr list`를 제공한다. `--json`은 명령 앞·뒤와 하위 명령 사이에 사용할 수 있다.
`--allow`, `--protect`, `--test`는 여러 값 및 반복 지정을 지원한다.
`verify` 기본 phase는 `RUNTIME`, Python은 현재 인터프리터다.
`--wrapper-ok`, `--candidate-hash-override`, `--oracle-hash-override`는 반증 시험용이며
실패·오래된 근거를 PASS로 바꾸지 않는다.

종료코드: 성공/PASS/유효한 승인 `0`, FAIL/HOLD/무효한 승인 `1`, 입력·권한·저장소 오류 `2`.
성공과 실행 중 거절은 단일 JSON 객체를 stdout에 출력한다. argparse의 구문 오류는
일반적인 stderr 사용법 출력과 종료코드 `2`를 따른다.

## 판정과 보관

- `.dev-verify/verify.db`: 7개 테이블, 외래키 활성화, WAL. `runs`, `gate_decisions`,
  `approvals`, `decisions`의 UPDATE/DELETE는 DB 트리거가 거절한다. ADR 수정 API는 없으며,
  존재하는 ADR을 `--supersedes ID`로 참조하는 새 레코드를 추가한다.
- `.dev-verify/blobs/<sha256>`: 비Git 저장소에서도 삭제된 assert/raises를 비교할 수 있도록
  스냅샷 원문을 보관한다. 읽을 때 원문 해시를 확인한다. `manifest_json`과 오라클 경로 JSON은
  실제 파일명 철자(NFD 포함)를 보존하고, 해시 계산과 보호 경로 비교에는 NFC 정규화를 적용한다.
  NFC 정규화 후 같은 이름이 되는 서로 다른 파일은 모호한 해시를 피하도록 거절한다.
- 해시 순회는 링크를 먼저 검사한다. 기본적으로 내부·외부·깨진 링크 모두 거절한다.
  Python API의 `allow_symlinks=True`도 외부 이동과 순환 링크는 거절한다.
  `.git`, `.dev-verify`, `__pycache__`, `.venv`, `venv`, `node_modules`, `.pytest_cache`는 제외한다.
  제외 디렉터리나 루트 밖을 오라클 경로로 지정할 수 없다.
- 스냅샷 파일 비교에 Git status/diff를 함께 사용한다. Git의 기존 dirty/untracked 상태는
  스냅샷에 포함되므로, 스냅샷 이후 실제 바이트가 달라진 파일만 변경으로 취급한다.
  Git 커밋·푸시를 실행하는 기능은 없다.
- 오라클 파일/디렉터리, 보호 경로, 모든 `conftest.py`의 변경과 허용 경로 이탈은 FAIL이다.
  변경된 테스트의 새 skip/skipif/xfail, assert/pytest.raises 감소·삭제를 AST와 라인 비교로
  검사한다. 제거된 assert 라인은 보수적으로 약화로 판정하므로 assert 교체도 거절될 수 있다.
  필요한 스냅샷 원문을 복원할 수 없는 테스트는 `BASELINE_CONTENT_UNAVAILABLE`로 FAIL한다.
- 실제 pytest는 `-v --junitxml=...`로 실행한다. JUnit testcase를 중복 합산하지 않고
  pass/failure/error/skip을 계산한다. collection 오류, 비정상 종료, 시간초과, 실행 불가는
  `EXECUTION_INCOMPLETE`로 HOLD다. 종료코드 0이어도 JUnit이 없거나 깨졌으면 보수적으로
  ERROR/HOLD다. 환경의 `PYTEST_ADDOPTS`와 자동 로드 외부 플러그인은 차단한다.
- 현재 실패나 패치 위반이 있으면 FAIL이 먼저 적용된다. 이후 오래된 해시, 계획 위험 상향,
  실행 미완료, 필수 검사 0건/skip, 선행 HOLD는 HOLD다. 순수 R0 문서 변경은 실행 상태가
  COMPLETED이면 검사 0건이어도 정적으로 통과할 수 있다. R1은 명시 요청 시 보존하며,
  명확한 비공유 util 표식이 없으므로 일반 코드·미지 확장자는 최소 R2다.
- 동일 `(change_id, phase, candidate_tree_hash, oracle_hash)`의 선행 실패·FAIL·HOLD는
  녹색 재실행으로 해소되지 않는다. `PRIOR_FAILURE_UNRESOLVED`는 FAIL,
  `PRIOR_HOLD_UNRESOLVED`는 HOLD다. 기존 원장을 바꾸는 해제 명령은 없다.
  검토 후 새 후보/오라클 또는 새 change로 새 검증을 만든다. 위험 상향 역시 계획을 검토하고
  적절한 위험등급의 새 change를 만들어 진행한다.
- 실행 전후 후보 및 오라클을 다시 확인하고, history 조회·run·gate 기록은 하나의 SQLite
  쓰기 트랜잭션으로 직렬화한다. 최신 RUNTIME 관측과 대응 PASS만 승인할 수 있다.
  승인 검증은 현재 파일·현재 오라클·최신 RUNTIME 근거 및 승인 decision을 다시 대조한다.

## 구조

- `dev_verify/cli.py`, `__main__.py`: 명령행 진입점.
- `store.py`, `hashing.py`: SQLite 원장, 스냅샷과 해시.
- `runner.py`, `patch_guard.py`, `gate.py`, `risk.py`: 실행, 패치·위험 검사, 판정.
- `tests/`: CLI 전체 흐름과 반증 시험.

## 시험 방법과 결과

```bash
python -m pytest -q
```

2026-12-12, Python 3.11.17에서 **76 passed** (새 가상환경에 `pip install -e ".[dev]"` 후 실행).
CI는 Python 3.11~3.14를 대상으로 설정했으며 다른 버전은 로컬 미검증이다.

`test_falsification_ac.py`는 AC01/02/03/04/07/08/12/18/19/20/21/22/28와 P04/06/09를
실제 파일·SQLite·pytest 프로세스로 검사한다. 환경변수만 달리한 동일 후보의 실패→성공
관측을 이용해 다중 관측 비은폐를 검증한다. `test_cli_e2e.py`는 실제 `git init` 저장소에서
초기화→스냅샷→change→동결→약화 FAIL→복구 및 정상 수정 PASS→승인→승인 검증→1바이트
수정 거절을 subprocess로 검사한다. 임시 후보 저장소는 프로젝트의 `.test-tmp/`에 만들고
종료 시 삭제한다. 커밋은 만들지 않는다.

## MVP의 한계

역할은 CLI 인자이며 사용자 인증이 아니다. pytest는 현재 사용자 권한으로 실행되고
OS 샌드박스를 제공하지 않는다. AST/라인 규칙은 명시된 약화 패턴을 탐지하며 Python 코드의
모든 의미적 약화를 증명하지 않는다. SQLite 트리거는 일반 UPDATE/DELETE를 막지만 DB 파일을
직접 교체하거나 트리거를 제거할 권한을 가진 사용자를 막는 외부 신뢰 저장소는 아니다.
검사 전후 비교로 변경을 탐지하지만 적대적인 동시 파일 교체에 대한 원자적 파일시스템
격리는 제공하지 않는다. 이런 한계는 운영 배포·인증·격리 완료를 뜻하지 않는다.

## 관련 프로젝트

| 저장소 | 설명 |
|---|---|
| [`dev-verify-core`](https://github.com/ryu-daehyun82/dev-verify-core) | AST 분석·FTS5 검색·Logic IR 시뮬레이션·FastAPI 경계를 포함한 전체 검증 코어 (별도 패키지) |
| [`aica-orchestrator`](https://github.com/ryu-daehyun82/aica-orchestrator) | 서명 허가·예산 예약·멱등 추론 기반 AI 실행 통제 및 하이브리드 라우팅 커널 |
| [`llm-safety-guard`](https://github.com/ryu-daehyun82/llm-safety-guard) | 다층 LLM 방어 가드 · 불변 헌법 정책 엔진 · WriteGate · Context Trust Gate |

## 라이선스

[MIT](LICENSE). Copyright (c) 2026 dany.
