import json
from dataclasses import replace
from itertools import permutations
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.domain.reports import ReportSeverity, RunBinding
from ip_geofeed.github.client import ApiError, GitHubAPI
from ip_geofeed.github.currency import (
    current_run,
    publisher_current,
)
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    TITLE,
    Issues,
    tracking_issue,
    update,
)
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from tests.support.fixtures import (
    TEST_RUN,
    bind_fixture,
    fixture_document,
    reconcile_fixture,
    report_fixture,
    report_json,
    report_window,
    response,
)
from tests.support.issue_api import (
    ISSUE,
    MAIN,
    PATH,
    REPOSITORY,
    REVISION,
    RUN,
    TRACKING,
    PublisherFixture,
    http,
    page,
)


class PublisherTests(PublisherFixture):
    def test_tracking_issue_reselected_after_final_currency_before_patch(self) -> None:
        for changed in (False, True):
            with self.subTest(changed=changed):
                selected = ISSUE if not changed else dict(ISSUE, body="operator removed marker")
                currency = Mock(side_effect=(report_window(), report_window()))

                def exchange(
                    _path: str,
                    _budget: Deadline,
                    _token: str,
                    *,
                    method: str,
                    payload: dict[str, str] | None,
                    selected: dict[str, object] = selected,
                    currency: Mock = currency,
                ) -> Response:
                    if method == "GET":
                        return response([selected] if currency.call_count == 2 else [ISSUE])
                    self.assertEqual(method, "PATCH")
                    self.assertIsNotNone(payload)
                    return response(dict(ISSUE, state="closed", state_reason="completed"))

                self.exchange.reset_mock()
                self.exchange.side_effect = exchange
                if changed:
                    with self.assertRaisesRegex(FetchError, "issue-selection-changed"):
                        reconcile_fixture(
                            self.issues, currency, self.audit, self.publication, REVISION
                        )
                else:
                    self.assertEqual(
                        reconcile_fixture(
                            self.issues, currency, self.audit, self.publication, REVISION
                        ),
                        "closed",
                    )
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["GET", "GET"] if changed else ["GET", "GET", "PATCH"],
                )

    def test_new_run_created_during_final_main_read_prevents_patch(self) -> None:
        for superseded in (False, True):
            with self.subTest(superseded=superseded):
                main_reads = 0
                newer = dict(RUN, id=11, run_number=71)

                def exchange(
                    path: str,
                    _budget: Deadline,
                    _token: str,
                    *,
                    method: str,
                    payload: dict[str, str] | None,
                    superseded: bool = superseded,
                    newer: dict[str, object] = newer,
                ) -> Response:
                    nonlocal main_reads
                    if method == "PATCH":
                        self.assertIsNotNone(payload)
                        return response(dict(ISSUE, state="closed", state_reason="completed"))
                    if path.endswith("/runs/10"):
                        return response(RUN)
                    if "/runs?" in path:
                        return page([RUN, newer] if superseded and main_reads == 2 else [RUN])
                    if path.endswith("/heads/main"):
                        main_reads += 1
                        return response(MAIN)
                    return response([ISSUE])

                self.exchange.reset_mock()
                self.exchange.side_effect = exchange
                outcome = reconcile_fixture(
                    self.issues,
                    lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                    self.audit,
                    self.publication,
                    REVISION,
                )
                self.assertEqual(outcome, "superseded" if superseded else "closed")
                self.assertEqual(
                    sum(call.kwargs["method"] == "PATCH" for call in self.exchange.call_args_list),
                    int(not superseded),
                )

    def test_issue_body_normalises_crlf_only_and_keeps_exact_bot_marker(self) -> None:
        body = MARKER + "\r\n\n old \r\ntail\rwith-CR\r\n"
        row = dict(ISSUE, body=body)
        self.assertEqual(
            tracking_issue(row, 97),
            replace(TRACKING, body=MARKER + "\n\n old \ntail\rwith-CR\n"),
        )
        for unmarked in (
            dict(row, body=None),
            dict(row, body=MARKER + "\rold"),
            dict(row, body=MARKER + " \r\nold"),
            dict(row, body=" " + body),
            dict(row, body="other\r\n" + body),
            dict(row, user={"login": "human"}),
            dict(row, pull_request={}),
        ):
            with self.subTest(unmarked=unmarked):
                self.assertIsNone(tracking_issue(unmarked, 97))
        self.assertEqual(tracking_issue(dict(row, body=MARKER), 97), replace(TRACKING, body=MARKER))
        for malformed in (dict(row, body=[]), dict(row, pull_request=False)):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                tracking_issue(malformed, 97)

    def test_crlf_issue_is_idempotent_and_competing_trackers_block_writes(self) -> None:
        audit = report_json("audit", REVISION, "warning")

        def exchange(
            _path: str,
            _budget: Deadline,
            _token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            if method == "GET":
                return response([ISSUE])
            self.assertEqual(method, "PATCH")
            assert payload is not None
            return response(dict(ISSUE, **payload))

        self.exchange.side_effect = exchange
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
            "updated",
        )
        intended = self.exchange.call_args.kwargs["payload"]["body"]
        crlf = dict(ISSUE, body=intended.replace("\n", "\r\n", 1))

        self.exchange.reset_mock()
        self.exchange.side_effect = [response([crlf]), response([crlf]), http(201, body=crlf)]
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
            "unchanged",
        )
        self.exchange.assert_called_once()

        self.exchange.reset_mock()
        self.exchange.side_effect = [response([crlf, dict(ISSUE, number=98, state="closed")])]
        with self.assertRaisesRegex(ApiError, "multiple-tracking-issues"):
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION)
        self.exchange.assert_called_once()

    def test_crlf_write_reply_and_ambiguous_readback_confirm_without_replay(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew\n"}
        expected = dict(ISSUE, **payload)
        observed = dict(expected, body=payload["body"].replace("\n", "\r\n"))
        old = dict(ISSUE, body=MARKER + "\r\nold")
        for issue, replies, methods in (
            (None, [http(201, body=observed)], ["POST"]),
            (None, [http(503), response([observed])], ["POST", "GET"]),
            (TRACKING, [http(504), response(old), response(observed)], ["PATCH", "GET", "GET"]),
        ):
            with self.subTest(methods=methods):
                self.exchange.reset_mock()
                self.exchange.side_effect = replies
                self.issues.write(issue, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list], methods
                )

    def test_ambiguous_create_is_never_resent_and_requires_exact_readback(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        for failure in (
            FetchError("network-io-unavailable", transient=True),
            OSError("must not become a public diagnostic"),
            http(102),
            http(503),
            http(520),
            http(201, body={"number": 1}),
        ):
            for matches in (True, False):
                with self.subTest(failure=failure, matches=matches):
                    self.setUp()
                    observed = [dict(ISSUE, **payload)] if matches else [ISSUE]
                    self.exchange.side_effect = [failure, response(observed)]
                    if matches:
                        self.issues.write(None, payload)
                    else:
                        with self.assertRaisesRegex(
                            ApiError, "issue-write-unconfirmed operation=issue-create"
                        ):
                            self.issues.write(None, payload)
                    self.assertEqual(
                        [call.kwargs["method"] for call in self.exchange.call_args_list],
                        ["POST", "GET"],
                    )

    def test_ambiguous_patch_reads_exact_number_and_validates_intended_state(self) -> None:
        for number in (ISSUE["number"], 98):
            with self.subTest(number=number):
                self.setUp()
                payload = {"state": "closed", "state_reason": "completed"}
                self.exchange.side_effect = [
                    http(504),
                    response(dict(ISSUE, number=number, **payload)),
                ]
                if number == ISSUE["number"]:
                    self.issues.write(TRACKING, payload)
                else:
                    with self.assertRaisesRegex(
                        ApiError, "issue-write-unconfirmed operation=issue-patch"
                    ):
                        self.issues.write(TRACKING, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["PATCH", "GET"],
                )
                self.assertEqual(self.exchange.call_args.args[0], f"{PATH}/{ISSUE['number']}")

    def test_ambiguous_create_polls_absence_until_confirmed_without_resending(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [
            http(503, {"retry-after": "5"}),
            response([]),
            response([]),
            response([dict(ISSUE, **payload)]),
        ]
        self.issues.write(None, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["POST", "GET", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 8)  # Retry-After plus the two consistency waits.

    def test_write_response_identity_conflict_cannot_be_confirmed_by_another_issue(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [
            http(201, body=ISSUE),
            response([dict(ISSUE, number=98, **payload)]),
        ]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, payload)
        self.assertEqual(self.exchange.call_count, 2)

        self.exchange.reset_mock()
        self.exchange.side_effect = [response(dict(ISSUE, body="removed marker"))]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-patch"):
            self.issues.write(TRACKING, {"state": "closed", "state_reason": "completed"})
        self.exchange.assert_called_once()

    def test_persistent_absence_stops_after_three_readback_observations(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [http(503), response([]), response([]), response([])]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["POST", "GET", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 3)

    def test_ambiguous_patch_polls_only_the_exact_old_state(self) -> None:
        payload = {"state": "closed", "state_reason": "completed"}
        self.exchange.side_effect = [http(504), response(ISSUE), response(dict(ISSUE, **payload))]
        self.issues.write(TRACKING, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["PATCH", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 1)
        self.exchange.reset_mock()
        for row in (
            dict(ISSUE, body="removed marker"),
            dict(ISSUE, title="operator changed it"),
            {},
        ):
            with self.subTest(row=row):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(504), response(row)]
                with self.assertRaisesRegex(
                    ApiError, "issue-write-unconfirmed|invalid-issue-response"
                ):
                    self.issues.write(TRACKING, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["PATCH", "GET"],
                )

    def test_ambiguous_create_stops_immediately_on_duplicate_or_unreadable_observation(
        self,
    ) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        observations: tuple[object, ...] = ([ISSUE, dict(ISSUE, number=98)], {})
        for observed in observations:
            with self.subTest(observed=observed):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(503), response(observed)]
                with self.assertRaisesRegex(
                    ApiError, "multiple-tracking-issues|issue-search-unavailable"
                ):
                    self.issues.write(None, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["POST", "GET"],
                )
                self.assertEqual(self.timer.tick, 0)

    def test_readback_wait_uses_the_remaining_publisher_deadline(self) -> None:
        self.timer.sleep(119.5)
        self.exchange.side_effect = [http(503), response([])]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, {"title": TITLE, "body": MARKER + "\nnew"})
        self.assertEqual(self.exchange.call_count, 2)
        self.assertEqual(self.timer.tick, 120)

    def test_write_on_throttle_is_not_retried_or_reconciled_as_ambiguity(self) -> None:
        self.exchange.return_value = http(429, {"retry-after": "3"})
        with self.assertRaisesRegex(
            ApiError, "operation=issue-create status=429 attempt=1 throttle=secondary"
        ):
            self.issues.write(None, {"title": TITLE})
        self.exchange.assert_called_once()

    def test_creator_filter_does_not_turn_malformed_rows_into_absence(self) -> None:
        users: tuple[dict[str, object], ...] = (
            {},
            {"user": None},
            {"user": []},
            {"user": {}},
            {"user": {"login": None}},
            {"user": {"login": " "}},
            {"user": {"login": f"{BOT} "}},
            {"user": {"login": BOT}, "pull_request": None},
        )
        for user in users:
            with self.subTest(user=user):
                issue = {key: value for key, value in ISSUE.items() if key != "user"} | user
                self.exchange.return_value = response([issue])
                with self.assertRaisesRegex(ApiError, "issue-search-unavailable"):
                    reconcile_fixture(
                        self.issues,
                        report_window,
                        report_json("audit", REVISION, "warning"),
                        self.publication,
                        REVISION,
                    )
        self.assertTrue(
            all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
        )
        self.exchange.return_value = response(
            [
                dict(ISSUE, user={"login": "human"}),
                dict(ISSUE, number=98, body=None),
                dict(ISSUE, number=99, pull_request={}),
            ]
        )
        self.assertIsNone(self.issues.find())

    def test_issue_pagination_does_not_accept_duplicates_or_a_contradictory_next_page(self) -> None:
        unmarked = [dict(ISSUE, number=index, body=None) for index in range(100, 199)]
        for final in ([unmarked[0]], [dict(ISSUE, number=13)]):
            self.exchange.side_effect = [response([ISSUE, *unmarked]), response(final)]
            with self.assertRaisesRegex(
                ApiError, "issue-search-unavailable|multiple-tracking-issues"
            ):
                self.issues.find()
        self.exchange.side_effect = [response([*unmarked, ISSUE]), response([])]
        self.assertEqual(self.issues.find(), TRACKING)
        self.exchange.side_effect = [
            http(200, {"link": '<https://not-github.example/>; rel="next"'}, [])
        ]
        with self.assertRaisesRegex(ApiError, "issue-pagination-inconsistent"):
            self.issues.find()

    def test_run_count_duplicates_and_stale_reruns_do_not_establish_currency(self) -> None:
        earlier = [dict(RUN, id=100 + i, run_number=i) for i in range(1, 51)]
        for pages in (
            [page(earlier, 51), page([RUN], 50)],
            [page([RUN], 2)],
            [page(earlier, 52), page([earlier[0], RUN], 52)],
            [page([RUN, dict(RUN, id=100)])],
            [page([dict(RUN, run_attempt=1)])],
            [page([RUN], 501)],
        ):
            with self.subTest(pages=len(pages)):
                self.exchange.side_effect = [response(RUN), *pages]
                with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                    current_run(self.api, REPOSITORY, REVISION, 10, 2)
        self.exchange.side_effect = [response(RUN), page([dict(RUN, run_attempt=3)])]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))
        self.exchange.side_effect = [response(dict(RUN, run_attempt=3))]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))

    def test_publication_delay_and_small_rerun_clock_inversion_still_allow_recovery(self) -> None:
        run = dict(RUN, created_at="2026-11-21T16:00:01Z", run_started_at="2026-11-21T16:00:00Z")
        clock = replace(self.timer.clock, wall=lambda: self.timer.clock.wall() + 7200)
        api = GitHubAPI(self.wire, "synthetic", Deadline(clock, 120), self.log)
        audit = json.loads(self.audit)
        audit["observations"]["snapshot_at"] = "2026-11-21T04:00:00Z"  # Exactly 12 h at evaluation.
        snapshot = [response(run), page([run]), response(MAIN), page([run])]
        self.exchange.side_effect = [
            *snapshot,
            response([ISSUE]),
            *snapshot,
            response([ISSUE]),
            response(dict(ISSUE, state="closed", state_reason="completed")),
        ]

        action = update(
            Issues(api, REPOSITORY),
            lambda: publisher_current(api, REPOSITORY, REVISION, TEST_RUN.id, TEST_RUN.attempt),
            bind_fixture(json.dumps(audit)),
            bind_fixture(self.publication),
            REVISION,
            run=TEST_RUN,
        )

        self.assertEqual(action, "closed")
        listing = self.exchange.call_args_list[1].args[0]
        self.assertEqual(
            parse_qs(urlsplit(listing).query)["created"], [">=2026-11-21T16:00:00+00:00"]
        )
        self.assertEqual(
            self.exchange.call_args.kwargs["payload"],
            {
                "state": "closed",
                "state_reason": "completed",
            },
        )

    def test_malformed_attempt_start_cannot_authorise_issue_mutation(self) -> None:
        for invalid in (
            {key: value for key, value in RUN.items() if key != "run_started_at"},
            dict(RUN, run_started_at=None),
            dict(RUN, run_started_at="2026-11-21T16:00:00"),
            dict(RUN, run_started_at="2026-11-21T15:59:57.999999Z"),
            dict(RUN, run_started_at="2026-11-21T16:00:01Z"),
        ):
            with self.subTest(invalid=invalid):
                self.exchange.reset_mock()
                self.exchange.side_effect = [
                    response(invalid),
                    page([invalid]),
                    response(MAIN),
                    page([invalid]),
                ]
                with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                    update(
                        self.issues,
                        lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                        bind_fixture(self.audit),
                        bind_fixture(self.publication),
                        REVISION,
                        run=TEST_RUN,
                    )
                self.assertTrue(
                    all(
                        call.kwargs["method"] == "GET" and "/issues" not in call.args[0]
                        for call in self.exchange.call_args_list
                    )
                )

    def test_both_reports_must_match_attempt_even_when_revision_is_unchanged(self) -> None:
        other = RunBinding(TEST_RUN.id, 1)
        for audit_run, publication_run in (
            (other, TEST_RUN),
            (TEST_RUN, other),
            (TEST_RUN, TEST_RUN),
        ):
            with self.subTest(audit_run=audit_run, publication_run=publication_run):
                issues = Mock()
                issues.find.return_value = TRACKING
                action = update(
                    issues,
                    report_window,
                    bind_fixture(self.audit, audit_run),
                    bind_fixture(self.publication, publication_run),
                    REVISION,
                    run=TEST_RUN,
                )
                recovery = audit_run == publication_run == TEST_RUN
                self.assertEqual(action, "closed" if recovery else "updated")
                self.assertEqual(
                    issues.write.call_args.args[1]["state"], "closed" if recovery else "open"
                )

    def test_retry_during_final_guard_rechecks_full_currency_and_issue_selection(self) -> None:
        for newer_run in (False, True):
            with self.subTest(newer_run=newer_run):
                self.setUp()
                snapshot = [response(RUN), page([RUN]), response(MAIN), page([RUN])]
                after_delay = (
                    [response(RUN), page([RUN, dict(RUN, id=11, run_number=71)])]
                    if newer_run
                    else snapshot
                )
                self.exchange.side_effect = [
                    *snapshot,
                    response([ISSUE]),
                    response(RUN),
                    page([RUN]),
                    http(503),
                    response(MAIN),
                    *after_delay,
                    response([dict(ISSUE, body="marker removed during delay")]),
                ]
                outcome = reconcile_fixture(
                    self.issues,
                    lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                    self.audit,
                    self.publication,
                    REVISION,
                )
                self.assertEqual(outcome, "superseded" if newer_run else "unchanged")
                self.assertTrue(
                    all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
                )
                self.assertEqual(
                    sum(call.args[0].endswith("/runs/10") for call in self.exchange.call_args_list),
                    3,
                )

    def test_production_reconciles_one_issue_through_open_update_close_and_reopen(self) -> None:
        existing: dict[str, object] | None = None
        writes: list[str] = []
        foreign = dict(ISSUE, number=45, user={"login": "operator"})

        def exchange(
            path: str,
            _budget: Deadline,
            token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            nonlocal existing
            self.assertEqual(token, "synthetic-credential")
            if method == "GET":
                return response([foreign] if existing is None else [foreign, existing])
            assert payload is not None
            writes.append(method)
            if method == "POST":
                self.assertIsNone(existing)
                self.assertEqual(path, PATH)
                self.assertEqual(payload["title"], TITLE)
                self.assertTrue(payload["body"].startswith(MARKER + "\n"))
                existing = dict(ISSUE, **payload)
                return response(existing, status=201)
            self.assertEqual(path, f"{PATH}/{ISSUE['number']}")
            assert existing is not None
            existing = dict(existing, **payload)
            return response(existing)

        self.exchange.side_effect = exchange
        cases: tuple[tuple[ReportSeverity | None, str, str], ...] = (
            ("warning", "opened", "open"),
            ("warning", "unchanged", "open"),
            ("failure", "updated", "open"),
            (None, "closed", "closed"),
            ("failure", "updated", "open"),
            (None, "closed", "closed"),
        )
        for severity, action, state in cases:
            audit = report_json("audit", REVISION, severity)
            self.assertEqual(
                reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
                action,
            )
            assert existing is not None
            self.assertEqual(existing["state"], state)
        self.assertEqual(writes, ["POST", "PATCH", "PATCH", "PATCH", "PATCH"])
        self.assertEqual(self.timer.tick, 1)  # A second absent snapshot was required before create.

    def test_transient_empty_list_does_not_create_a_duplicate(self) -> None:
        warning = report_json("audit", REVISION, "warning")
        self.exchange.side_effect = [response([]), response([ISSUE]), response([ISSUE]), http(403)]
        with self.assertRaisesRegex(ApiError, "operation=issue-patch"):
            reconcile_fixture(self.issues, report_window, warning, self.publication, REVISION)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["GET", "GET", "GET", "PATCH"],
        )
        self.assertEqual(self.exchange.call_args.args[0], f"{PATH}/{ISSUE['number']}")
        self.assertEqual(self.timer.tick, 1)

    def test_confirmed_absence_still_requires_fresh_currency_before_post(self) -> None:
        warning = report_json("audit", REVISION, "warning")
        self.exchange.side_effect = [response([]), response([])]
        current = Mock(side_effect=[report_window(), None])
        self.assertEqual(
            reconcile_fixture(self.issues, current, warning, self.publication, REVISION),
            "superseded",
        )
        self.assertEqual(current.call_count, 2)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list], ["GET", "GET"]
        )

    def test_currency_is_order_independent_but_only_for_complete_trusted_evidence(self) -> None:
        earlier = dict(RUN, id=9, run_number=69)
        for later, expected in (
            (dict(RUN, id=11, run_number=71), False),
            (dict(RUN, id=11, run_number=71, event="pull_request"), True),
            (dict(RUN, id=11, run_number=71, head_repository={"full_name": "other/fork"}), True),
        ):
            for rows in permutations((RUN, earlier, later)):
                with self.subTest(ids=[row["id"] for row in rows], expected=expected):
                    self.exchange.side_effect = [response(RUN), page(list(rows))]
                    self.assertEqual(current_run(self.api, REPOSITORY, REVISION, 10, 2), expected)
                    # Neither a newer run nor an earlier one can substitute for the missing origin.
                    self.exchange.side_effect = [response(RUN), page([earlier, later])]
                    with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                        current_run(self.api, REPOSITORY, REVISION, 10, 2)

    def test_equivalent_findings_are_idempotent_across_order_and_duplicates(self) -> None:
        report = report_fixture("audit", REVISION)
        report.add("input", "warning", "first-warning")
        report.add("authority", "warning", "second-warning")
        report.add("authority", "info", "geofeed-signature-not-verified")

        def exchange(
            _path: str,
            _budget: Deadline,
            _token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            if method == "GET":
                return response([ISSUE])
            self.assertEqual(method, "PATCH")
            assert payload is not None
            return response(dict(ISSUE, **payload))

        self.exchange.side_effect = exchange
        current = Mock(return_value=report_window())
        raw = json.dumps(fixture_document(report))
        self.assertEqual(
            reconcile_fixture(self.issues, current, raw, self.publication, REVISION), "updated"
        )
        intended = self.exchange.call_args.kwargs["payload"]
        observed = response([dict(ISSUE, **intended)])
        for rows in permutations(report.findings):
            for findings in (rows, (*rows, rows[0])):
                with self.subTest(findings=findings):
                    audit = json.dumps(
                        dict(fixture_document(report), findings=findings), sort_keys=True
                    )
                    self.exchange.reset_mock()
                    self.exchange.side_effect = [observed]
                    self.assertEqual(
                        reconcile_fixture(self.issues, current, audit, self.publication, REVISION),
                        "unchanged",
                    )
                    self.exchange.assert_called_once()
                    self.assertEqual(self.exchange.call_args.kwargs["method"], "GET")

    def test_null_or_malformed_final_currency_does_not_allow_close(self) -> None:
        snapshot = [response(RUN), page([RUN]), response(MAIN), page([RUN])]
        for final, code in (
            ([response(None)], "workflow-currency-unavailable"),
            ([response(dict(RUN, head_repository=None))], "workflow-currency-unavailable"),
            ([response(RUN), page([dict(RUN, event=None)])], "workflow-currency-unavailable"),
            (
                [
                    response(RUN),
                    page([RUN]),
                    response(dict(MAIN, object={"type": "commit", "sha": None})),
                ],
                "malformed-main-reference",
            ),
            ([response(RUN), page([RUN]), response(None)], "malformed-main-reference"),
        ):
            with self.subTest(code=code, final=final):
                self.exchange.reset_mock()
                self.exchange.side_effect = [*snapshot, response([ISSUE]), *final]
                with self.assertRaisesRegex(ApiError, code):
                    reconcile_fixture(
                        self.issues,
                        lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                        self.audit,
                        self.publication,
                        REVISION,
                    )
                self.assertTrue(
                    all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
                )
