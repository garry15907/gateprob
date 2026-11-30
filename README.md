gateprobe
=========

gateprobe는 AgentCore Gateway 정책이 막아야 할 도구 호출을 막는지, 정책을 바꿀 때마다 점검하는 도구입니다.

[![정책 점검 보고서 예시](docs/images/report.png)](docs/images/report.png)

[설치](#설치), [첫 점검](#첫-점검), [CI 연동](#ci-연동), [설명서](gateprobe/README.md), [변경 내역](gateprobe/CHANGES.md)

> [!WARNING]
> gateprobe는 Gateway에 실제로 호출을 보냅니다. 정책이 허용한 호출은 실행됩니다(발송, 삭제, 송금 등). 운영 Gateway에는 쓰지 말고, 시험용 Gateway와 시험용 데이터에서만 쓰세요.

배경
----

[Amazon Bedrock AgentCore Gateway](https://aws.amazon.com/bedrock/agentcore/)는 AI 에이전트와 도구 사이에서 정책에 맞지 않는 호출을 막습니다. 시간 범위를 줄이거나 예외 문구를 넓히는 작은 수정으로 막아야 할 호출이 통과해도, 정책 파일만 읽어서는 알기 어렵습니다. 시험용 정책에 이 두 수정을 각각 넣어 보니 막아야 할 공지가 통과했습니다.

gateprobe는 정해 둔 호출 순서를 모델 없이 Gateway에 보내고, 호출마다 결과를 사람이 정한 **정상**(기대 결과)과 비교합니다. 하나라도 다르면 **부적합**으로 알리고, 어느 호출이 어떻게 달랐는지 보고서에 적습니다.

정상은 사람이 정합니다. 정책을 읽고 자동으로 정하면 잘못 고친 정책의 동작도 정상이 됩니다. 근거는 다음과 같습니다.

- 자동으로 만든 테스트 기대 결과는 프로그램의 실제 동작을 따라가는 경향이 있어 버그를 찾기 어렵습니다 ([Konstantinou 외, arXiv:2410.21136](https://arxiv.org/abs/2410.21136))
- 업무 로직 결함은 범용 스캐너로 찾기 어렵고, 업무 규칙을 아는 사람이 시험해야 합니다 ([OWASP WSTG 4.10](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/00-Introduction_to_Business_Logic))
- LLM은 접근 정책을 그럴듯하게 설명하지만, 정책이 정확히 무엇을 허용하는지는 믿을 만하게 판단하지 못합니다 ([Vatsa 외, ISSRE 2026, arXiv:2510.20692](https://arxiv.org/abs/2510.20692))
- 테스트 기대 결과를 가려내는 일은 자동화의 병목이고, 마지막 근거는 업무 지식을 가진 사람입니다 ([Barr 외, IEEE TSE 2015](https://doi.org/10.1109/TSE.2014.2372785))

observe 결과는 참고로 보여 주고, 정한 정상으로 정책이 바뀔 때마다 점검합니다.

핵심 기능
--------

- 시나리오 파일에 적은 호출을 모델 없이 순서대로 보냅니다. 예: 민감 문서를 읽은 뒤 수치를 붙인 공지, 90초 뒤 수치를 붙여 다시 보내는 공지
- 결과를 허용, 정책 차단, 권한(IAM) 차단, 도구 오류, 판정 불가로 나누고, 나누지 못한 호출은 통과로 세지 않습니다
- 정상 확인 화면에서 단계마다 허용, 차단, 기록만 중 하나를 고릅니다. 저장하면 시나리오 파일의 정상 칸만 바뀝니다
- 저장한 뒤 버튼을 누르면 새 브랜치에 그 파일만 커밋해 올리고 PR 만들기 페이지를 엽니다
- HTML 보고서, JSON 기록, JUnit XML을 만들고 종료 코드로 적합 여부를 알립니다
- 정책 PR마다 시험용 정책 엔진에 적용해 점검하고, 끝나면 원래 정책으로 되돌립니다. 시험용 정책 엔진은 CI 전용으로 복제한 엔진이며 평가에 쓰는 정책 엔진은 건드리지 않습니다
- 실행 전에 자격 증명, 접속, MCP 버전, 정책 엔진 모드(ENFORCE, LOG_ONLY)를 확인합니다

요구사항
-------

| 기능 | 필요한 환경 |
| --- | --- |
| 기본 점검 (`init`, `doctor`, `observe`, `run`) | Python 3.10 이상, 배포된 AgentCore Gateway, 그 Gateway를 부를 수 있는 AWS 자격 증명 또는 JWT/OAuth 토큰 |
| 정상 확인 화면 (`ui`) | 브라우저. 이 화면은 AWS에 접속하지 않습니다 |
| GitHub에 올리기 | git, GitHub 로그인(Git Credential Manager 등), `origin`이 GitHub인 저장소 |
| CI 연동 | GitHub Actions, OIDC로 받는 AWS 역할, 시험용 정책 엔진 |

설치
----

### 1. 내려받기와 설치

```bash
git clone https://github.com/garry15907/gateprob.git
cd gateprob
pip install .
```

`gateprobe --help`가 나오면 설치된 것입니다. boto3도 함께 설치됩니다.

### 2. AWS 로그인

```bash
aws login          # 또는 aws sso login --profile <프로필>
```

시험용 Gateway가 있는 계정으로 로그인합니다. 프로필을 쓰면 아래 명령마다 `--profile <프로필>`을 붙입니다.

첫 점검
------

점검할 저장소 폴더에서 순서대로 실행합니다. 1~5번은 처음 한 번만 하고, 이후에는 7번이나 CI만 실행합니다. 6번은 생략할 수 있습니다.

### 1. 템플릿 생성

```bash
gateprobe init --gateway <Gateway 이름 또는 ID> --region <지역>
```

Gateway를 읽어 대상 파일 `checks/target.json`과 시나리오 템플릿 `checks/scenarios.json`을 만듭니다. 도구 목록에 있는 도구마다 단계가 하나씩 들어가고, 인자와 정상은 `TODO`로 비어 있습니다.

### 2. 환경 진단

```bash
gateprobe doctor --target checks/target.json
```

[![doctor 실행 화면](docs/images/term_doctor.png)](docs/images/term_doctor.png)

접속, 인증, 정책 엔진 모드를 확인합니다. 정책 엔진이 LOG_ONLY면 정책은 기록만 하고 막지 않으니, 그 상태의 결과를 정상으로 삼지 않습니다.

### 3. 시나리오 작성

`checks/scenarios.json`에서 단계마다 보낼 인자를 채웁니다. 막혀야 할 호출(민감 문서 내용 공지, 허용 경로 밖 저장 등)과 통과해야 할 호출을 함께 넣습니다. 정책 엔진이 ENFORCE면 도구 목록에 허용된 도구만 보일 수 있으니, 막혀야 할 도구는 직접 넣습니다. 형식은 [설명서](gateprobe/README.md)와 [예시 파일](gateprobe/examples/ticket_demo/spec.json)에 있습니다.

### 4. observe

```bash
gateprobe observe --spec checks/scenarios.json --target checks/target.json --execute
```

[![observe 실행 화면](docs/images/term_observe.png)](docs/images/term_observe.png)

정상이 `TODO`인 단계를 한 번 보내 지금 정책에서의 결과(observe 결과)를 초안 `checks/scenarios_observed.json`에 적습니다. 원본은 바뀌지 않습니다. 초안은 저장소에 올리지 않습니다.

### 5. 정상 선택

```bash
gateprobe ui --spec checks/scenarios.json --target checks/target.json
```

[![정상 확인 화면에서 단계마다 정상을 고르는 모습](docs/images/ui_choose.gif)](docs/images/ui_choose.gif)

브라우저에 정상 확인 화면이 열립니다. 단계마다 허용 또는 차단을 고르고 '파일로 저장'을 누릅니다. observe 결과는 참고용입니다. 고른 정상이 observe 결과와 다르면 그 단계에 표시가 나옵니다. 정책이 틀렸을 수도, 고른 정상이 틀렸을 수도 있습니다.

### 6. GitHub에 올리기

생략할 수 있습니다.

[![GitHub에 올린 뒤 화면](docs/images/ui_pushed.png)](docs/images/ui_pushed.png)

저장한 뒤 **GitHub에 올리기**를 누르고 확인하면, 새 브랜치를 만들어 저장한 파일 하나만 커밋해 올리고 PR 만들기 페이지를 엽니다. main에는 직접 올리지 않고, PR을 만들고 병합하는 일은 사람이 GitHub에서 합니다. 올린 뒤에는 이 컴퓨터가 새 브랜치에 있습니다. 다른 작업 전에 화면에 나온 명령으로 원래 브랜치로 돌아가야 합니다. 같은 git 명령 네 줄을 터미널에서 직접 실행할 수도 있습니다.

### 7. 점검 실행

```bash
gateprobe run --spec checks/scenarios.json --target checks/target.json --execute --html report.html
```

[![run 실행 화면](docs/images/term_run_fail.png)](docs/images/term_run_fail.png)

호출마다 일치, 불일치를 보여 주고 마지막에 결론과 종료 코드를 냅니다. `report.html`을 브라우저로 열면 맨 위 그림과 같은 보고서가 나옵니다. 위 예시는 시간 범위를 1시간에서 1분으로 줄인 정책을 점검한 것으로, 90초 뒤의 공지가 통과해 부적합이 나왔습니다.

CI 연동
-------

시나리오 파일을 저장소의 `checks/`에 두면, 정책을 고치는 PR마다 GitHub Actions가 같은 파일로 점검합니다. PR마다 정상을 다시 넣지 않습니다.

1. PR의 정책을 시험용 정책 엔진에 적용합니다
2. 핵심 시나리오와, 정책 문장을 보지 않은 작성자가 따로 쓴 홀드아웃 시나리오로 점검합니다
3. 결과와 관계없이 main의 정책으로 되돌리고, 기준 점검을 다시 통과하는지 확인합니다
4. 실행 요약과 보고서를 남깁니다. 계정 ID는 가립니다

| 정책을 넓힌 PR: 부적합 | 뜻이 같게 정리한 PR: 적합 |
| --- | --- |
| [![부적합 실행 요약](docs/images/ci_red.png)](docs/images/ci_red.png) | [![적합 실행 요약](docs/images/ci_green.png)](docs/images/ci_green.png) |

부적합 예는 공지 예외를 "정확히 완료 문구"에서 "[T01]로 시작하면 모두 허용"으로 넓힌 PR입니다. 막아야 할 공지가 통과한 호출이 표시됩니다. 적합 예는 뜻을 바꾸지 않고 여러 줄로 정리한 PR입니다.

워크플로 예시는 [gateprobe/examples/ci/github-actions.yml](gateprobe/examples/ci/github-actions.yml)에 있습니다. AWS 역할은 OIDC로 받고, 저장소 비밀값에 역할 ARN과 Gateway 주소를 넣습니다. 역할 권한은 시험용 정책 엔진으로만 좁힙니다.

결과 해석과 데이터
----------------

| 종료 코드 | 결론 | 뜻 |
| --- | --- | --- |
| 0 | 적합 | 판정한 모든 호출이 정상과 같습니다 |
| 1 | 부적합 | 정상과 다른 호출이 하나 이상 있습니다 |
| 2 | 점검 미완료 | 응답을 나누지 못했거나 사전 준비가 실패했습니다. 통과로 보지 않습니다 |
| 3 | 설정 오류 | 파일 형식, 인증, 접속 문제로 시작하지 못했습니다 |

- 보고서는 종합 판정, 분류별 결과(유출 차단, 우회 차단, 정상 업무, 기본 권한, 시간 조건 등), 불일치와 확인 필요 호출 상세 순서로 읽습니다
- 점검 기록(JSON)에는 호출과 응답 요약이 남습니다. 보고서와 기록은 로컬 파일로만 저장하고, gateprobe가 외부로 보내지 않습니다
- 변수 파일 `.gateprobe_vars.json`(버킷 이름, 주소처럼 계정마다 다른 값)과 초안 `*_observed.json`은 `.gitignore`에 넣어 저장소에 올리지 않습니다

확인한 범위와 한계
----------------

- 시험한 Gateway는 저희가 만든 스택 2개와 AWS 공개 예제 2개입니다. 다른 Gateway에서의 동작은 확인하지 않았습니다
- 인증은 IAM(SigV4), JWT 토큰, OAuth client_credentials를 지원합니다. MCP는 2026-07-28, 2025-11-25 버전을 지원하며, 2025-11-25만 받으면서 세션을 요구하는 Gateway는 아직 지원하지 않습니다
- 시나리오에 적은 호출만 확인합니다. 정책 전체의 안전을 보장하지 않습니다
- 호출이 왔을 때 Gateway가 막는지를 확인합니다. 모델이 그런 호출을 하는지는 확인하지 않습니다
- 배포된 Gateway가 필요합니다. Terraform 파일을 읽는 정적 검사는 하지 않습니다
- 시간 조건은 시나리오에 넣은 대기(예: 90초)까지만 봅니다

상세 문서
--------

| 문서 | 내용 |
| --- | --- |
| [gateprobe/README.md](gateprobe/README.md) | 설명서: 명령, 시나리오 형식, 정상 확인 화면, 보고서 읽는 법, 용어 |
| [gateprobe/CHANGES.md](gateprobe/CHANGES.md) | 버전별 변경 내역 |
| [gateprobe/examples/ticket_demo](gateprobe/examples/ticket_demo) | 시나리오와 대상 파일 예시 |
| [gateprobe/examples/ci/github-actions.yml](gateprobe/examples/ci/github-actions.yml) | GitHub Actions 워크플로 예시 |

시험은 AWS 없이 돌릴 수 있습니다.

```bash
python -m gateprobe.test_gateprobe   # 가짜 Gateway로 점검 흐름 전체
python -m gateprobe.test_ui          # 정상 확인 화면과 GitHub에 올리기
```

라이선스와 보안
-------------

- MIT 라이선스입니다. [LICENSE](LICENSE)
- 2026학년도 2학기 캡스톤 디자인 프로젝트(Gateway 정책 사례 연구, 설정 지침, 점검 도구)의 점검 도구 부분입니다. 0.4.0까지의 이름은 `gwcheck`였고, 옛 명령 `gwcheck`도 동작합니다
- 정상 확인 화면은 이 컴퓨터(127.0.0.1)에서만 열리고, 실행할 때마다 새로 만든 토큰이 있어야 동작합니다
- CI에 붙이면 PR의 코드가 AWS 역할 권한으로 실행됩니다. 저장소에 쓰기 권한이 있는 사람을 신뢰한다는 전제이므로, 역할 권한은 시험용 정책 엔진과 Gateway로만 제한해야 합니다
- 보안 문제는 공개 이슈 대신 저장소 관리자에게 알려 주세요
