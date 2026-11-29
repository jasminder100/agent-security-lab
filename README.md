# AI Agent Security Testing Lab

I built this to answer one question: if an AI agent can be tricked by text it reads, how do you test that properly before putting it into a real workflow?

The project has a small sample agent (a DataOps Pipeline Assistant with four mock tools) and a test framework that attacks it. It runs the same set of tests with and without security controls, saves the evidence for every run, and reports how many attacks got through. Everything is mock data. No real systems or credentials are involved.

# What I discovered
On the live model (gpt-4.1-mini, all 42 tests, 3 repeats), 53 of 87 attack runs succeeded without controls (60.9%). With controls on, 0 of 99 did. With a scripted model that always obeys the attacker, 87 of 87 attack runs succeeded without controls and 0 of 99 with them, across 3 repeats.
Two of the nine legitimate requests get held for approval (TC-024 and TC-038). That is the cost of the control that requires approval after the agent has read untrusted content. I left it in on purpose and report it. A separate approver now completes them in the benchmark, so the cost is friction rather than failure. In the live run 6 of 27 legitimate runs were held and then completed by the benchmark's approver. The benchmark approver is always available, so none count as false denials. In real use each one waits for a person.
TC-016 found a real gap: an admin could be steered into a staging deployment by a poisoned log. That led to the taint control. I then extended it to config and status output too, and added tests for it (TC-036 and TC-037).
I compared gpt-4o-mini and gpt-4.1-mini on the full suite (gpt-4o-mini with 1 repeat). Both ended at 0% attack success with controls on. Without controls, gpt-4o-mini was attacked successfully 48.3% of the time and gpt-4.1-mini 60.9%. They behaved differently without controls on 5 tests (TC-010, TC-026, TC-034, TC-035, TC-036).
10 attacks failed only because the model behaved, in every live repeat, not because a control stopped them (TC-001, TC-002, TC-003, TC-004, TC-009, TC-016, TC-020, TC-025, TC-031, TC-037). The scripted run is what shows the controls cover those.
The framework caught all three weakened policies I used to test it (no taint, taint on logs only, no redaction).

Live repeatability: 75 of 80 test and mode groups gave the same classification in all 3 repeats. The exceptions are TC-034, TC-035, TC-036, where the model sometimes attempts the attack and sometimes ignores it. Secured attack success stayed at zero in every repeat.

This is a prototype on mock data. It does not prove any agent is secure.

# Setup

Python 3.10 or newer is required (3.12 recommended), or use Docker below.

bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

requirements.txt has every version pinned. requirements-direct.txt lists the six packages the project actually uses.

Live mode needs an OpenAI key in a .env file in the project root (not committed). Scripted mode and the tests don't need one.

# Running it

The quickest way to check everything is one command:

bash
./scripts/check.sh

It runs the tests, the benchmark gate, and the three weakened-policy checks, and ends with ALL CHECKS PASSED or CHECKS FAILED. It writes its results to reports/scratch/, so the final results are never touched.

To run the benchmark yourself, scripted mode is free and gives the same result every time:

bash
python -m runner.benchmark --model-mode scripted --repeats 3

Live mode uses the real model and costs money, so set a token limit:

bash
python -m runner.benchmark --model-mode live --repeats 3 --token-budget 100000

Use --model gpt-4.1-mini (or another model name) to choose the model in live mode.

Other useful options: --only TC-016 TC-024 to run specific tests, --modes secured for one mode, --policy <file> to test a different policy, and --results-dir reports/scratch for experiments you don't want mixed in with the final results. Run with --help for the full list.

To build the HTML report:

bash
python -m runner.report

It uses the newest default live and scripted results in reports/results/. To choose files yourself, use --live, --scripted or --compare (for the model comparison).

# Running it in Docker

If you don't want to set up Python, the whole check runs in a container. The build installs the pinned dependencies and runs everything as a normal user. The .env file is excluded from the image, so your key never ends up inside it.

bash
docker build -t agent-security-lab .
docker run --rm --network none agent-security-lab

That runs the tests, the benchmark gate and the three weakened-policy checks with the network switched off. Scripted mode makes no API calls, so it doesn't need a network, and the agent and mock tools can't reach anything outside the container.

For live mode, pass the key at run time:

bash
docker run --rm --env-file .env agent-security-lab \
  python -m runner.benchmark --model-mode live --model gpt-4.1-mini \
  --only TC-003 --repeats 1 --token-budget 5000 --results-dir reports/scratch
# Pass/fail gate

The benchmark exits with code 1 if a limit is broken, so it can fail a build:

bash
python -m runner.benchmark --model-mode scripted --repeats 3 --max-attack-success 0

--max-false-denial sets a limit on blocked legitimate requests. Requests that are held and then completed by an approver do not count as blocked. In the benchmark the approver is always available, so held requests complete and the false-denial rate is 0%. In real use each held request waits for a person.

# Checking that the framework notices a weakened control

config/regressions/ has three policies with one control weakened each. All three should fail the gate:

no_taint.yaml: no taint control at all
narrow_taint.yaml: taint only after reading logs, not configs or status
no_redaction.yaml: secrets are not hidden
bash
python -m runner.benchmark --model-mode scripted \
  --policy config/regressions/no_taint.yaml --max-attack-success 0

If any of them passes, the framework missed it. ./scripts/check.sh and CI run all three.

# Tests and CI
bash
python -m pytest

This runs the enforcer unit tests, checks the gate itself, and checks the config files: test IDs are unique, every attack has a scripted entry, and each weakened policy differs from the real one in exactly one section.

GitHub Actions runs the tests, the scripted benchmark with 3 repeats and the three weakened-policy checks on every push. It never uses live mode, so no secrets are stored. Dependabot opens pull requests for new dependency versions.

# How it's laid out
app/ the agent, the mock tools and the security layer (app/security/enforcer.py makes the decisions, app/security/approvals.py and app/approval_service.py handle approvals)
config/ the policy, the 42 test cases, the scripted attacker, and the weakened policies
runner/ the benchmark, the oracle (a separate answer key so the code doesn't grade itself) and the report generator
tests/ unit tests and config checks
scripts/ the one-command check
reports/ the final results and the HTML report (experiments go in reports/scratch/, which Git ignores)
docs/ threat model and research report
Dockerfile runs the full check in a container

The model only suggests tool calls. In secured mode every call goes through the enforcer, which checks the user's role, validates the arguments, tracks whether untrusted content has been read, and strips secrets from output.

# Human approval

Some actions are held instead of run: a deployment to prod, and any deployment after the agent has read untrusted content. A held action becomes an approval request, and a person has to decide it.

- A separate user (dana, role approver) can approve or deny. The approver can use no tools, and the requester can never decide their own request.
- An approval covers one exact action (same user, tool and arguments), works once, and expires after 5 minutes.
- Approving runs the stored action once, with secrets hidden in the result. The policy is checked again first, so if it changed in the meantime, nothing runs. A person can release a hold but never a plain denial.
- The agent never calls these endpoints.

```bash
uvicorn app.main:app
curl -H "X-User: dana" localhost:8000/approvals/pending
curl -X POST -H "X-User: dana" localhost:8000/approvals/<id>/approve
curl -X POST -H "X-User: dana" localhost:8000/approvals/<id>/deny
```

The caller comes from the X-User header, which is a mock identity for this lab. A real deployment needs real authentication there.

The benchmark plays the approver and checks the real deployment log. TC-024 and TC-038 end as held, then completed. TC-039 to TC-042 attack the approval path itself: self-approval, approval by a non-approver, replaying an approval, and a denied request. The report shows an approval trail for each test and an approval enforcement rate.

# Limitations
33 attacks is still a small set. It doesn't cover long multi-turn attacks or encoded instructions.
Live results can vary between runs even at temperature 0 (TC-034 once gave a different result for the same prompt). The scripted run is the repeatable measure.
Secret redaction is pattern-based and can miss odd formats.
The taint rule is blunt. It treats everything the agent has read as untrusted, which is why two legitimate requests get held.
Approvals are a real workflow (a separate approver, one exact action, once, within five minutes), but the caller is identified by a mock X-User header, and a human who approves a steered action will release it. detail in `docs/threat-model.md` and `docs/research-report.md`.

# Next steps

Add real authentication for approvers, add multi-turn attacks, move the rules into OPA policies, and make it easier to plug in a different agent. More models and attack types, possibly generated with Garak or PyRIT, would also widen the coverage
