"""Check workflow trust and execution; actionlint still checks Actions syntax."""

import json
from copy import deepcopy
from textwrap import indent

from tests.contracts._workflow_yaml import Fields, parse_workflow
from tests.support.workflows import (
    CHECK_EXACT_CONTEXT,
    CHECKOUT,
    CI_LIVE,
    GITHUB_CREDENTIAL_EXPRESSION,
    INSTALL_ISO,
    LIVE_JOB,
    MAIN,
    MAINTENANCE_JOB,
    PR_EVENT,
    PUBLISHER_JOB,
    REPOSITORY,
    SETUP_PYTHON,
    TRUSTED_CONTEXT_OK,
    TRUSTED_EVENTS,
    TRUSTED_MAIN,
    VALIDATE_JOB,
    Edit,
    WorkflowFixture,
    _append,
    _at,
    _consistent_pins,
    _delete,
    _fixture_step,
    _live,
    _maintenance,
    _mapping,
    _publisher,
    _reverse_mappings,
    _sequence,
    _set,
    _swap_checks,
    _validate,
    config,
)


class WorkflowTests(WorkflowFixture):
    def test_setup_invariants_reject_drift_without_the_canonical_comparison(self) -> None:
        filename = "validate.yml"
        steps = (*VALIDATE_JOB, "steps")
        known = self._setup_pins("live-audit.yml", parse_workflow(config("live-audit.yml")))

        def check(candidate: Fields) -> None:
            _consistent_pins(known + self._setup_pins(filename, candidate))

        self._reject_workflow_changes(
            filename,
            check,
            {
                "persisted checkout credentials": (
                    _set((*steps, 0, "with", "persist-credentials"), True),
                    "checkout.with.persist-credentials",
                ),
                "different immutable action": (
                    _set((*steps, 0, "uses"), f"actions/other@{'a' * 40}"),
                    "checkout.uses",
                ),
                "inconsistent immutable pin": (
                    _set((*steps, 1, "uses"), f"{SETUP_PYTHON}@{'a' * 40}"),
                    "action pins must agree",
                ),
                "different Python pin file": (
                    _set((*steps, 1, "with", "python-version-file"), "other-version"),
                    "setup-python.with.python-version-file",
                ),
                "duplicate Python setup": (
                    _append(steps, {"uses": f"{SETUP_PYTHON}@{'a' * 40}"}),
                    "action outside the two required setup steps",
                ),
            },
        )

    def test_validate_rejects_unreviewed_steps_and_skipped_or_tolerated_checks(self) -> None:
        steps = (*VALIDATE_JOB, "steps")
        fixtures = {
            "unnamed run": "- run: echo unexpected",
            "quoted run key": "- 'run': echo unexpected",
            "flow step": "- {run: echo unexpected}",
            "bare list marker": "-\n    run: echo unexpected",
            "extra pinned action": f"- uses: {CHECKOUT}@{'a' * 40}",
        }
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                **{
                    case: (
                        _append(steps, _fixture_step(step)),
                        "validate.steps: incorrect step count",
                    )
                    for case, step in fixtures.items()
                },
                "reordered required steps": (_swap_checks, "validate.steps[3].run"),
                "unexpected workflow defaults": (
                    _set(("defaults",), {"run": {"shell": "sh"}}),
                    "validate.yml: unexpected or missing keys",
                ),
                "disabled step": (
                    _set((*steps, 5, "if"), "${{ false }}"),
                    "validate.steps[6]: unexpected or missing keys",
                ),
                "tolerated step failure": (
                    _set((*steps, 5, "continue-on-error"), True),
                    "validate.steps[6]: unexpected or missing keys",
                ),
                "disabled job": (
                    _set((*VALIDATE_JOB, "if"), "${{ false }}"),
                    "validate: unexpected or missing keys",
                ),
                "tolerated job failure": (
                    _set((*VALIDATE_JOB, "continue-on-error"), True),
                    "validate: unexpected or missing keys",
                ),
            },
        )

    def test_live_audit_rejects_unreviewed_commands_and_skipped_or_tolerated_checks(self) -> None:
        steps = (*LIVE_JOB, "steps")

        def before_install(document: Fields) -> None:
            _sequence(_at(document, steps), "mutation target").insert(2, {"run": "echo unexpected"})

        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "extra multiline command": (
                    _set((*steps, 2, "run"), INSTALL_ISO + "echo unexpected\n"),
                    "live.steps[3].run",
                ),
                "extra unnamed command": (
                    _append(steps, {"run": "echo unexpected"}),
                    "live.steps: incorrect step count",
                ),
                "command before ISO installation": (
                    before_install,
                    "live.steps: incorrect step count",
                ),
                "disabled step": (
                    _set((*steps, 3, "if"), "${{ false }}"),
                    "live.steps[4].if",
                ),
                "tolerated job failure": (
                    _set((*LIVE_JOB, "continue-on-error"), True),
                    "live: unexpected or missing keys",
                ),
            },
        )

    def test_publisher_rejects_unreviewed_commands_and_tolerated_failures(self) -> None:
        steps = (*PUBLISHER_JOB, "steps")
        self._reject_workflow_changes(
            "live-audit.yml",
            _publisher,
            {
                "unnamed run": (
                    _append(steps, {"run": "echo unexpected"}),
                    "publish-issue.steps: incorrect step count",
                ),
                "tolerated step failure": (
                    _set((*steps, 2, "continue-on-error"), True),
                    "publish-issue.steps[3]: unexpected or missing keys",
                ),
                "tolerated job failure": (
                    _set((*PUBLISHER_JOB, "continue-on-error"), True),
                    "publish-issue: unexpected or missing keys",
                ),
            },
        )

    def test_maintenance_rejects_extra_commands_and_tolerated_failures(self) -> None:
        run = (*MAINTENANCE_JOB, "steps", 2, "run")

        def append_command(document: Fields) -> None:
            original = _at(document, run)
            assert isinstance(original, str)
            _set(run, original + "echo unexpected\n")(document)

        self._reject_workflow_changes(
            "python-maintenance.yml",
            _maintenance,
            {
                "extra multiline command": (append_command, "check-python.steps[3].run"),
                "tolerated job failure": (
                    _set((*MAINTENANCE_JOB, "continue-on-error"), True),
                    "check-python: unexpected or missing keys",
                ),
            },
        )

    def test_yaml_rejects_unsupported_constructs_before_contract_checks(self) -> None:
        cases = {
            "duplicate nested key": (
                'on: {push: {branches: [main], "branches": [main]}}',
                "duplicate mapping key",
            ),
            "anchor": ("name: &unused Probe", "anchors"),
            "alias": ("name: *alias", "aliases"),
            "merge": ("jobs: {<<: {}}", "merge keys"),
            "quoted merge": ("jobs: {'<<': {}}", "merge keys"),
            "version directive": ("%YAML 1.1\n---\non: {}", "directives"),
            "unknown directive": ("%IGNORED value\n---\nname: Probe", "directives"),
            "tag directive": ("%TAG !p! tag:example.org,2026:\n---\nname: Probe", "directives"),
            "tag": ("name: !!str Probe", "tags"),
            "non-specific tag": ("name: ! Probe", "tags"),
            "multiple documents": ("name: One\n---\nname: Two", "one well-formed document"),
            "invalid syntax": ("jobs: {", "one well-formed document"),
            "invalid root": ("[name, Probe]", "workflow must be a mapping"),
            "boolean key": ("true: value", "mapping keys must be strings"),
            "legacy boolean": ("persist-credentials: off", "ambiguous plain scalar"),
            "case-variant boolean": ("persist-credentials: FALSE", "non-canonical scalar"),
            "zero-padded integer": ("timeout-minutes: 010", "non-canonical scalar"),
            "non-decimal integer": ("timeout-minutes: 0xa", "non-canonical scalar"),
            "float": ("timeout-minutes: 10.0", "non-canonical scalar"),
            "timestamp": ("name: 2026-12-13", "non-canonical scalar"),
        }
        self.assertEqual(
            parse_workflow('on: {workflow_dispatch: null}\nname: "off"'),
            {"on": {"workflow_dispatch": None}, "name": "off"},
        )
        for case, (source, reason) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(AssertionError, reason):
                parse_workflow(source)

    def test_workflow_contracts_accept_formatting_and_mapping_order_changes(self) -> None:
        checks = {
            "validate.yml": (_validate,),
            "live-audit.yml": (_live, _publisher),
            "python-maintenance.yml": (_maintenance,),
        }
        for filename, checkers in checks.items():
            with self.subTest(workflow=filename):
                control = parse_workflow(config(filename))
                relabelled = deepcopy(control)
                for job in _mapping(relabelled["jobs"], "jobs").values():
                    for step in _sequence(_mapping(job, "job")["steps"], "steps"):
                        _mapping(step, "step")["name"] = "A different literal label"
                for reformatted in (
                    "---\n# YAML formatting only\n" + json.dumps(control, indent=2) + "\n...\n",
                    json.dumps(_reverse_mappings(relabelled), indent=2),
                ):
                    candidate = parse_workflow(reformatted)
                    for checker in checkers:
                        checker(candidate)
                    self.assertEqual(
                        self._setup_pins(filename, candidate), self._setup_pins(filename, control)
                    )

    def test_setup_rejects_extra_credentials_and_type_confusion(self) -> None:
        inputs = (*VALIDATE_JOB, "steps", 0, "with")
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                "missing disable": (
                    _delete(inputs, "persist-credentials"),
                    "checkout.with: unexpected or missing keys",
                ),
                "quoted boolean": (
                    _set((*inputs, "persist-credentials"), "false"),
                    "checkout.with.persist-credentials",
                ),
                "boolean equals integer": (
                    _set((*inputs, "fetch-depth"), False),
                    "checkout.with.fetch-depth",
                ),
                "integer equals boolean": (
                    _set((*inputs, "persist-credentials"), 0),
                    "checkout.with.persist-credentials",
                ),
                "checkout token input": (
                    _set((*inputs, "token"), "${{ github.token }}"),
                    "checkout.with: unexpected or missing keys",
                ),
                "checkout SSH key": (
                    _set((*inputs, "ssh-key"), "${{ secrets.TEST_SSH_KEY }}"),
                    "checkout.with: unexpected or missing keys",
                ),
                "mutable checkout ref": (
                    _set((*VALIDATE_JOB, "steps", 0, "uses"), f"{CHECKOUT}@v7"),
                    "checkout.uses: actions/checkout requires an immutable SHA",
                ),
            },
        )

    def test_publisher_context_is_independent_and_has_no_checkout_or_credentials(self) -> None:
        job = ("jobs", "publisher-context")
        step = (*job, "steps", 0)
        self._reject_workflow_changes(
            "live-audit.yml",
            _publisher,
            {
                "missing gate": (_delete(("jobs",), "publisher-context"), "live-audit.yml.jobs"),
                "bypass dependency": (
                    _set((*PUBLISHER_JOB, "needs"), ["live"]),
                    "publish-issue.needs",
                ),
                "dependent on audit": (_set((*job, "needs"), "live"), "publisher-context:"),
                "write grant": (
                    _set((*job, "permissions"), {"issues": "write"}),
                    "publisher-context.permissions",
                ),
                "checkout": (
                    _append((*job, "steps"), {"uses": CHECKOUT}),
                    "publisher-context.steps:",
                ),
                "step skipped": (_set((*step, "if"), "false"), "publisher-context.steps[1]:"),
                "tolerated failure": (
                    _set((*job, "continue-on-error"), True),
                    "publisher-context:",
                ),
                "step failure ignored": (
                    _set((*step, "continue-on-error"), True),
                    "publisher-context.steps[1]:",
                ),
                "injected token": (
                    _set((*step, "env"), {"TOKEN": GITHUB_CREDENTIAL_EXPRESSION}),
                    "publisher-context.steps[1]:",
                ),
                "extra output": (_set((*job, "outputs"), {}), "publisher-context:"),
                "missing exact ref": (
                    _set(
                        (*step, "run"),
                        CHECK_EXACT_CONTEXT.replace("refs/heads/main", "refs/heads/Main"),
                    ),
                    "publisher-context.steps[1].run",
                ),
            },
        )

    def test_privilege_and_token_scope_fail_closed(self) -> None:
        write_step = (*PUBLISHER_JOB, "steps", 2)
        read_step = (*LIVE_JOB, "steps", 3)
        token_env: Fields = {"GH_ISSUE_TOKEN": "${{ github.token }}"}
        condition = (*PUBLISHER_JOB, "if")

        def change_condition(old: str, new: str) -> Edit:
            def edit(document: Fields) -> None:
                original = _at(document, condition)
                assert isinstance(original, str) and original.count(old) == 1
                _set(condition, original.replace(old, new, 1))(document)

            return edit

        self._reject_workflow_changes(
            "live-audit.yml",
            _publisher,
            {
                "workflow write-all": (
                    _set(("permissions",), "write-all"),
                    "live-audit.yml.permissions: expected a mapping",
                ),
                "job token": (
                    _set((*PUBLISHER_JOB, "env"), token_env),
                    "publish-issue: unexpected or missing keys",
                ),
                "wrong token": (
                    _set((*write_step, "env", "GH_ISSUE_TOKEN"), "${{ secrets.TEST_TOKEN }}"),
                    "publish-issue.steps[3].env.GH_ISSUE_TOKEN",
                ),
                "wrong output": (
                    _set(
                        (*write_step, "env", "PUBLICATION_REPORT"),
                        "${{ needs.live.outputs.audit }}",
                    ),
                    "publish-issue.steps[3].env.PUBLICATION_REPORT",
                ),
                "missing repository gate": (
                    change_condition(REPOSITORY + "\n  && ", ""),
                    "publish-issue.if",
                ),
                "missing main gate": (change_condition(MAIN + " && ", ""), "publish-issue.if"),
                "missing context success": (
                    change_condition("  && needs.publisher-context.result == 'success'\n", ""),
                    "publish-issue.if",
                ),
                "skipped gate accepted": (
                    change_condition(
                        "publisher-context.result == 'success'",
                        "publisher-context.result != 'failure'",
                    ),
                    "publish-issue.if",
                ),
                "real audit failure silenced": (
                    change_condition(" || needs.live.result == 'failure'", ""),
                    "publish-issue.if",
                ),
                "cancelled audit accepted": (
                    change_condition(
                        "needs.live.result == 'failure'", "needs.live.result == 'cancelled'"
                    ),
                    "publish-issue.if",
                ),
                "fork pull request admitted": (
                    change_condition(
                        "github.event_name == 'push'", "github.event_name == 'pull_request'"
                    ),
                    "publish-issue.if",
                ),
                "extra publisher grant": (
                    _set((*PUBLISHER_JOB, "permissions", "pull-requests"), "write"),
                    "publish-issue.permissions: unexpected or missing keys",
                ),
            },
        )
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "live write grant": (
                    _set((*LIVE_JOB, "permissions", "contents"), "write"),
                    "live.permissions.contents",
                ),
                "live step token": (
                    _set((*read_step, "env"), token_env),
                    "live.steps[4]: unexpected or missing keys",
                ),
                "token in step label": (
                    _set((*read_step, "name"), "${{ github.token }}"),
                    "live.steps[4].name: expected a literal step label",
                ),
                "live output swapped": (
                    _set(
                        (*LIVE_JOB, "outputs", "publication"), "${{ steps.checks.outputs.audit }}"
                    ),
                    "live.outputs.publication",
                ),
                "extra event": (
                    _set(("on", "pull_request_target"), None),
                    "live-audit.yml.on: unexpected or missing keys",
                ),
            },
        )

    def test_ref_token_step_requires_repo_main_and_trusted_event(self) -> None:
        pr = (*LIVE_JOB, "steps", 3)
        context = (*LIVE_JOB, "steps", 4)
        trusted = (*LIVE_JOB, "steps", 5)
        wrong_gates = {
            "fork main admitted": f"{MAIN} && {TRUSTED_EVENTS}",
            "non-main dispatch admitted": f"{REPOSITORY} && {TRUSTED_EVENTS}",
            "arbitrary event on canonical main admitted": f"{REPOSITORY} && {MAIN}",
            "pull request on canonical main admitted": TRUSTED_MAIN.replace(
                "'push'", "'pull_request'"
            ),
            "schedule or dispatch bypasses ref and repository": TRUSTED_MAIN.replace(
                TRUSTED_EVENTS, TRUSTED_EVENTS[1:-1]
            ),
            "trusted step disabled": "${{ false }}",
        }
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                **{
                    case: (
                        _set((*trusted, "if"), f"{TRUSTED_CONTEXT_OK} && {gate}"),
                        "live.steps[6].if",
                    )
                    for case, gate in wrong_gates.items()
                },
                "trusted step unconditional": (
                    _delete(trusted, "if"),
                    "live.steps[6]: unexpected or missing keys",
                ),
                "preflight outcome ignored": (
                    _set((*trusted, "if"), TRUSTED_MAIN),
                    "live.steps[6].if",
                ),
                "preflight failure masked by conclusion": (
                    _set(
                        (*trusted, "if"),
                        f"{TRUSTED_CONTEXT_OK.replace('.outcome', '.conclusion')} && {TRUSTED_MAIN}",
                    ),
                    "live.steps[6].if",
                ),
                "case-sensitive identity check omitted": (
                    _set((*context, "run"), "true"),
                    "live.steps[5].run",
                ),
                "PR path also runs on push": (
                    _set((*pr, "if"), f"{PR_EVENT} || github.event_name == 'push'"),
                    "live.steps[4].if",
                ),
            },
        )

    def test_ref_token_is_only_in_trusted_step_environment(self) -> None:
        steps = (*LIVE_JOB, "steps")
        trusted = (*steps, 5)
        env: Fields = {"GH_REF_TOKEN": GITHUB_CREDENTIAL_EXPRESSION}
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "workflow credential": (
                    _set(("env",), env),
                    "live-audit.yml: unexpected or missing keys",
                ),
                "job credential": (
                    _set((*LIVE_JOB, "env"), env),
                    "live: unexpected or missing keys",
                ),
                "checkout credential": (
                    _set((*steps, 0, "env"), env),
                    "live.checkout: unexpected or missing keys",
                ),
                "ISO bootstrap credential": (
                    _set((*steps, 2, "env"), env),
                    "live.steps[3]: unexpected or missing keys",
                ),
                "PR credential": (
                    _set((*steps, 3, "env"), env),
                    "live.steps[4]: unexpected or missing keys",
                ),
                "preflight credential": (
                    _set((*steps, 4, "env"), env),
                    "live.steps[5]: unexpected or missing keys",
                ),
                "missing ref token": (
                    _delete((*trusted, "env"), "GH_REF_TOKEN"),
                    "live.steps[6].env: unexpected or missing keys",
                ),
                "unexpected credential source": (
                    _set((*trusted, "env", "GH_REF_TOKEN"), "${{ secrets.TEST_TOKEN }}"),
                    "live.steps[6].env.GH_REF_TOKEN",
                ),
                "read token placed in an output": (
                    _set((*LIVE_JOB, "outputs", "audit"), GITHUB_CREDENTIAL_EXPRESSION),
                    "live.outputs.audit",
                ),
            },
        )

    def test_trusted_live_results_have_no_fallback(self) -> None:
        trusted = (*LIVE_JOB, "steps", 5)
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "unchecked failure": (
                    _set((*trusted, "continue-on-error"), True),
                    "live.steps[6]: unexpected or missing keys",
                ),
                "tolerated preflight failure": (
                    _set((*LIVE_JOB, "steps", 4, "continue-on-error"), True),
                    "live.steps[5]: unexpected or missing keys",
                ),
                "anonymous retry in shell": (
                    _set((*trusted, "run"), f"{CI_LIVE} || env -u GH_REF_TOKEN {CI_LIVE}"),
                    "live.steps[6].run",
                ),
                "incorrect report step id": (
                    _set((*trusted, "id"), "other"),
                    "live.steps[6].id",
                ),
                "audit output falls back to PR": (
                    _set(
                        (*LIVE_JOB, "outputs", "audit"),
                        "${{ steps.checks.outputs.audit || steps.pr-checks.outputs.audit }}",
                    ),
                    "live.outputs.audit",
                ),
                "publication output falls back to success": (
                    _set(
                        (*LIVE_JOB, "outputs", "publication"),
                        "${{ steps.checks.outputs.publication || 'success' }}",
                    ),
                    "live.outputs.publication",
                ),
            },
        )

    def test_execution_contract_checks_exact_settings_and_multiline_commands(self) -> None:
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                "changed PR branch": (
                    _set(("on", "pull_request", "branches"), ["*"]),
                    "validate.yml.on.pull_request.branches[1]",
                ),
            },
        )
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "changed schedule": (
                    _set(("on", "schedule", 0, "cron"), "31 6 * * 6"),
                    "live-audit.yml.on.schedule[1].cron",
                ),
                "changed timeout": (
                    _set((*LIVE_JOB, "timeout-minutes"), 139),
                    "live.timeout-minutes",
                ),
                "changed cancellation": (
                    _set((*LIVE_JOB, "concurrency", "cancel-in-progress"), False),
                    "live.concurrency.cancel-in-progress",
                ),
                "multiline folded into shell command": (
                    _set(
                        (*LIVE_JOB, "steps", 2, "run"),
                        _fixture_step("- >\n" + indent(INSTALL_ISO, "    ")),
                    ),
                    "live.steps[3].run",
                ),
            },
        )
        self._reject_workflow_changes(
            "python-maintenance.yml",
            _maintenance,
            {
                "wrong summary shell": (
                    _set((*MAINTENANCE_JOB, "steps", 2, "shell"), "sh"),
                    "check-python.steps[3].shell",
                ),
                "changed dispatch shape": (
                    _set(("on", "workflow_dispatch"), {}),
                    "python-maintenance.yml.on.workflow_dispatch",
                ),
            },
        )
