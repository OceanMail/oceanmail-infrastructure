#!/usr/bin/env python3
"""Fixture-based tests for verify-public-source.py.

No network access: every test below feeds already-constructed fixture data
(commit objects, workflow file text) straight to the pure check functions,
or exercises the pre-network input validation. Nothing here proves the
live GitHub API integration works — only that these functions classify
each fixture correctly. Run with:
python3 -m unittest discover -s scripts -p 'verify_public_source_test.py'
"""
import base64
import http.client
import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

_MODULE_PATH = Path(__file__).resolve().parent / "verify-public-source.py"
_SPEC = importlib.util.spec_from_file_location("verify_public_source", _MODULE_PATH)
verify_public_source = importlib.util.module_from_spec(_SPEC)
sys.modules["verify_public_source"] = verify_public_source
_SPEC.loader.exec_module(verify_public_source)


def commit_fixture(author_email: str, committer_email: str | None = None) -> dict:
    return {
        "sha": "a" * 40,
        "commit": {
            "author": {"email": author_email},
            "committer": {"email": committer_email or author_email},
        },
    }


class CommitIdentityPolicyTests(unittest.TestCase):
    def test_permitted_noreply_identity_is_verified(self):
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("286094352+Gordonfive@users.noreply.github.com")
        )
        self.assertEqual(result.state, "verified")

    def test_case_insensitive_noreply_domain_is_verified(self):
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("someone@USERS.NOREPLY.GITHUB.COM")
        )
        self.assertEqual(result.state, "verified")

    def test_prohibited_personal_looking_address_fails(self):
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("jane.doe@example.com")
        )
        self.assertEqual(result.state, "failed")
        self.assertIn("jane.doe@example.com", result.detail)

    def test_mismatched_author_and_committer_both_reported_when_either_fails(self):
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("ok@users.noreply.github.com", "leaked@example.com")
        )
        self.assertEqual(result.state, "failed")
        self.assertIn("leaked@example.com", result.detail)
        self.assertNotIn("ok@users.noreply.github.com", result.detail)

    def test_missing_email_fields_are_not_inspected_not_verified(self):
        result = verify_public_source.check_commit_identity_policy(
            {"sha": "a" * 40, "commit": {"author": {}, "committer": {}}}
        )
        self.assertEqual(result.state, "not_inspected")

    def test_lookalike_noreply_suffix_is_not_fooled(self):
        # "@users.noreply.github.com.evil.example" must not match the
        # anchored allowed pattern merely because it contains the substring.
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("attacker@users.noreply.github.com.evil.example")
        )
        self.assertEqual(result.state, "failed")

    def test_embedded_newline_in_local_part_is_not_matched(self):
        # [^@]+ alone would let a crafted local part smuggle a second,
        # unrelated-looking address past the anchored pattern.
        result = verify_public_source.check_commit_identity_policy(
            commit_fixture("junk\nreal@users.noreply.github.com")
        )
        self.assertEqual(result.state, "failed")


class WorkflowTextTests(unittest.TestCase):
    def test_clean_workflow_is_verified(self):
        text = """
        name: CI
        on: [push, pull_request]
        permissions:
          contents: read
        jobs:
          test:
            runs-on: ubuntu-24.04
            steps:
              - run: echo ok
        """
        result = verify_public_source.evaluate_workflow_text("ci.yml", text)
        self.assertEqual(result.state, "verified")

    def test_self_hosted_runner_fails(self):
        text = "jobs:\n  build:\n    runs-on: self-hosted\n"
        result = verify_public_source.evaluate_workflow_text("build.yml", text)
        self.assertEqual(result.state, "failed")
        self.assertIn("self-hosted", result.detail)

    def test_self_hosted_in_label_list_fails(self):
        text = "jobs:\n  build:\n    runs-on: [self-hosted, linux, x64]\n"
        result = verify_public_source.evaluate_workflow_text("build.yml", text)
        self.assertEqual(result.state, "failed")

    def test_pull_request_target_trigger_fails(self):
        text = "on:\n  pull_request_target:\n    types: [opened]\n"
        result = verify_public_source.evaluate_workflow_text("pr.yml", text)
        self.assertEqual(result.state, "failed")
        self.assertIn("pull_request_target", result.detail)

    def test_both_prohibited_patterns_are_both_reported(self):
        text = "on:\n  pull_request_target:\njobs:\n  build:\n    runs-on: self-hosted\n"
        result = verify_public_source.evaluate_workflow_text("both.yml", text)
        self.assertEqual(result.state, "failed")
        self.assertIn("self-hosted", result.detail)
        self.assertIn("pull_request_target", result.detail)

    def test_unrelated_mention_of_self_hosted_in_a_comment_is_a_known_text_match_limitation(self):
        # Documents, rather than hides, the text-matching tool's known
        # false-positive shape — see the module docstring's explicit
        # "not a complete YAML security parser" disclaimer.
        text = "# we used to run this on self-hosted, not anymore\non: push\nruns-on: ubuntu-24.04\n"
        result = verify_public_source.evaluate_workflow_text("commented.yml", text)
        self.assertEqual(result.state, "verified", "the pattern only matches an actual runs-on: value")


class WorkflowTextBypassTests(unittest.TestCase):
    """Realistic GitHub Actions spellings a prior version of the checker missed."""

    def test_double_quoted_self_hosted_is_detected(self):
        text = 'jobs:\n  build:\n    runs-on: "self-hosted"\n'
        result = verify_public_source.evaluate_workflow_text("q.yml", text)
        self.assertEqual(result.state, "failed")

    def test_single_quoted_self_hosted_is_detected(self):
        text = "jobs:\n  build:\n    runs-on: 'self-hosted'\n"
        result = verify_public_source.evaluate_workflow_text("q.yml", text)
        self.assertEqual(result.state, "failed")

    def test_block_style_self_hosted_first_item_is_detected(self):
        text = "jobs:\n  build:\n    runs-on:\n      - self-hosted\n"
        result = verify_public_source.evaluate_workflow_text("b.yml", text)
        self.assertEqual(result.state, "failed")

    def test_block_style_self_hosted_as_later_item_is_detected(self):
        text = "jobs:\n  build:\n    runs-on:\n      - linux\n      - self-hosted\n"
        result = verify_public_source.evaluate_workflow_text("b2.yml", text)
        self.assertEqual(result.state, "failed")

    def test_bare_pull_request_target_trigger_is_detected(self):
        text = "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
        result = verify_public_source.evaluate_workflow_text("bare.yml", text)
        self.assertEqual(result.state, "failed")
        self.assertIn("pull_request_target", result.detail)

    def test_pull_request_target_in_flow_sequence_is_detected(self):
        text = "on: [push, pull_request_target]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
        result = verify_public_source.evaluate_workflow_text("flow.yml", text)
        self.assertEqual(result.state, "failed")

    def test_similarly_named_label_is_not_a_false_positive(self):
        # "self-hosted-build-2" is a different token; the checker must not
        # match on a mere substring.
        text = "on: push\njobs:\n  build:\n    runs-on: self-hosted-build-2\n"
        result = verify_public_source.evaluate_workflow_text("similar.yml", text)
        self.assertEqual(result.state, "verified")

    def test_unrelated_key_starting_with_on_is_not_matched(self):
        text = "on: push\njobs:\n  build:\n    online-check: true\n    runs-on: ubuntu-24.04\n"
        result = verify_public_source.evaluate_workflow_text("notatrigger.yml", text)
        self.assertEqual(result.state, "verified")

    def test_quoted_runs_on_key_is_detected(self):
        text = 'jobs:\n  build:\n    "runs-on": self-hosted\n'
        result = verify_public_source.evaluate_workflow_text("qkey.yml", text)
        self.assertEqual(result.state, "failed")

    def test_single_quoted_on_key_is_detected(self):
        text = "'on':\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
        result = verify_public_source.evaluate_workflow_text("qkey2.yml", text)
        self.assertEqual(result.state, "failed")

    def test_quoted_pull_request_target_key_is_detected(self):
        text = 'on:\n  "pull_request_target":\njobs:\n  build:\n    runs-on: ubuntu-24.04\n'
        result = verify_public_source.evaluate_workflow_text("qkey3.yml", text)
        self.assertEqual(result.state, "failed")
        self.assertIn("pull_request_target", result.detail)

    def test_self_hosted_inside_a_conditional_expression_is_detected(self):
        text = (
            "jobs:\n  build:\n    runs-on: "
            "${{ github.repository == 'x' && 'self-hosted' || 'ubuntu-latest' }}\n"
        )
        result = verify_public_source.evaluate_workflow_text("expr.yml", text)
        self.assertEqual(result.state, "failed")

    def test_block_list_scan_stops_at_a_dedented_sibling_key(self):
        text = (
            "on: push\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on:\n"
            "      - ubuntu-24.04\n"
            "    needs:\n"
            "      - self-hosted-build\n"
        )
        result = verify_public_source.evaluate_workflow_text("sibling.yml", text)
        self.assertEqual(result.state, "verified")


class WorkflowExecutionTargetTests(unittest.TestCase):
    """A workflow whose runner this text check cannot resolve must read as
    not_inspected, never verified (issue #5)."""

    def _state(self, text):
        return verify_public_source.evaluate_workflow_text("ci.yml", text)

    def test_runner_group_block_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on:\n      group: some-group\n    steps:\n      - run: x\n"
        result = self._state(text)
        self.assertEqual(result.state, "not_inspected")
        self.assertIn("runner group", result.detail)

    def test_runner_group_flow_mapping_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on: { group: g, labels: [linux] }\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_expression_in_runs_on_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on: ${{ matrix.os }}\n"
        result = self._state(text)
        self.assertEqual(result.state, "not_inspected")
        self.assertIn("expression", result.detail)

    def test_expression_elsewhere_does_not_block_verification(self):
        text = "on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ${{ github.sha }}\n"
        self.assertEqual(self._state(text).state, "verified")

    def test_expression_in_folded_block_scalar_runs_on_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on: >-\n      ${{ matrix.os }}\n    steps:\n      - run: x\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_self_hosted_in_literal_block_scalar_runs_on_fails(self):
        text = "on: push\njobs:\n  t:\n    runs-on: |\n      self-hosted\n"
        self.assertEqual(self._state(text).state, "failed")

    def test_expression_in_multiline_flow_sequence_runs_on_is_not_inspected(self):
        text = 'on: push\njobs:\n  t:\n    runs-on: [\n      "${{ matrix.os }}"\n    ]\n'
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_runner_group_in_multiline_flow_mapping_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on: {\n      group: private-runners\n    }\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_self_hosted_in_multiline_flow_sequence_fails(self):
        text = "on: push\njobs:\n  t:\n    runs-on: [\n      self-hosted, linux\n    ]\n"
        self.assertEqual(self._state(text).state, "failed")

    def test_block_scalar_reusable_workflow_call_is_not_inspected(self):
        text = "on: push\njobs:\n  call:\n    uses: >-\n      ./.github/workflows/build.yml\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_expression_in_indentless_runs_on_sequence_is_not_inspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on:\n    - ${{ matrix.os }}\n    steps:\n    - run: x\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_indentless_sequence_scan_stops_at_sibling_key(self):
        text = "on: push\njobs:\n  t:\n    runs-on:\n    - ubuntu-24.04\n    env:\n      X: ${{ github.sha }}\n"
        self.assertEqual(self._state(text).state, "verified")

    def test_expression_in_multiline_double_quoted_runs_on_is_not_inspected(self):
        text = 'on: push\njobs:\n  t:\n    runs-on: "\\\n      ${{ matrix.os }}"\n'
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_multiline_quoted_reusable_workflow_call_is_not_inspected(self):
        text = "on: push\njobs:\n  call:\n    uses: '\n      ./.github/workflows/build.yml'\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_closed_quoted_runner_label_is_verified(self):
        text = 'on: push\njobs:\n  t:\n    runs-on: "ubuntu-24.04"\n    steps:\n      - run: echo ${{ github.sha }}\n'
        self.assertEqual(self._state(text).state, "verified")

    def test_remote_reusable_workflow_is_not_inspected(self):
        text = "on: push\njobs:\n  call:\n    uses: some-org/some-repo/.github/workflows/build.yml@0123abc\n"
        result = self._state(text)
        self.assertEqual(result.state, "not_inspected")
        self.assertIn("reusable workflow", result.detail)

    def test_local_reusable_workflow_is_not_inspected(self):
        text = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n"
        self.assertEqual(self._state(text).state, "not_inspected")

    def test_ordinary_step_action_is_not_a_reusable_workflow(self):
        text = "on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@abc\n"
        self.assertEqual(self._state(text).state, "verified")

    def test_prohibited_pattern_still_fails_before_uninspected(self):
        text = "on: push\njobs:\n  t:\n    runs-on: [self-hosted]\n  c:\n    uses: ./.github/workflows/x.yml\n"
        self.assertEqual(self._state(text).state, "failed")


class UnseenSpellingTests(unittest.TestCase):
    """YAML spellings that used to read as verified although the workflow
    used a prohibited setting, or may have."""

    JOB = "jobs:\n  t:\n    runs-on: ubuntu-24.04\n"

    def _state(self, text):
        return verify_public_source.evaluate_workflow_text("ci.yml", text).state

    def test_prohibited_settings_fail(self):
        cases = {
            "trigger in a flow mapping": "on: {pull_request_target: {}}\n" + self.JOB,
            "trigger in a flow mapping, no spaces": "on: {push: {},pull_request_target: }\n" + self.JOB,
            "label in a flow mapping": "on: push\njobs:\n  t:\n    runs-on: {labels: self-hosted}\n",
            "quoted label in a flow mapping": "on: push\njobs:\n  t:\n    runs-on: {labels: 'self-hosted'}\n",
            "label under labels": "on: push\njobs:\n  t:\n    runs-on:\n      labels: self-hosted\n",
            "byte order mark": "\ufeffon: pull_request_target\n" + self.JOB,
            "lone CR line breaks": ("on: pull_request_target\n" + self.JOB).replace("\n", "\r"),
            "CRLF line breaks": ("on:\n- pull_request_target\n" + self.JOB).replace("\n", "\r\n"),
            "hash inside a label": "on: push\njobs:\n  t:\n    runs-on: [a#b, self-hosted]\n",
            "hash inside quotes": "on: push\njobs:\n  t:\n    runs-on: ['a #b', self-hosted]\n",
            "anchor before a block": "on: push\njobs:\n  t:\n    runs-on: &r\n      - self-hosted\n",
            "tag before a block": "on: !!seq\n  - pull_request_target\n" + self.JOB,
            "flow closed at column 0": "on: [\npush,\npull_request_target\n]\n" + self.JOB,
            "other line separators before it": "# \u2028 \x0b \x85\non:\n  pull_request_target:\n" + self.JOB,
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self._state(text), "failed")

    def test_what_the_text_check_cannot_follow_is_not_inspected(self):
        cases = {
            "alias": "x: &r self-hosted\non: push\njobs:\n  t:\n    runs-on: *r\n",
            "alias in a list": "x: &r self-hosted\non: push\njobs:\n  t:\n    runs-on:\n      - *r\n",
            "alias in a flow list": "x: &r pull_request_target\non: [push, *r]\n" + self.JOB,
            "escape": 'on: "pull_request\\x5ftarget"\n' + self.JOB,
            "job in a flow mapping": "on: push\njobs: {t: {runs-on: self-hosted}}\n",
            "whole file in a flow mapping": "{on: pull_request_target, jobs: {t: {runs-on: ubuntu-24.04}}}\n",
            "explicit key": "? on\n: pull_request_target\n" + self.JOB,
            "reusable call in a flow mapping": (
                "on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n  c: {uses: ./.github/workflows/x.yml}\n"
            ),
            "no trigger": self.JOB,
            "no jobs": "on: push\n",
            "empty": "",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self._state(text), "not_inspected")

    def test_ordinary_workflows_stay_verified(self):
        cases = {
            "cron": "on:\n  schedule:\n    - cron: '17 */6 * * *'\n" + self.JOB,
            "quoted glob": "on:\n  push:\n    branches: ['*', \"release/**\"]\n" + self.JOB,
            "comment after the value": "on: push # not pull_request_target\n" + self.JOB,
            "comment after a label": "on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04 # not self-hosted\n",
            "step in a flow mapping": "on: push\n" + self.JOB + "    steps:\n      - {uses: actions/checkout@abc}\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertEqual(self._state(text), "verified")


class RefSemanticsTests(unittest.TestCase):
    def _http_error(self, code):
        import urllib.error
        return urllib.error.HTTPError("https://api.github.com/x", code, "err", {}, None)

    def test_expected_sha_comparison_ignores_hex_case(self):
        commit_obj = commit_fixture("ok@users.noreply.github.com")
        with patch.object(verify_public_source, "_api_get", return_value=commit_obj):
            checks, sha = verify_public_source.check_commit_identity("o", "r", "A" * 40, "A" * 40)
        match = [c for c in checks if c.name == "commit_matches_expected"][0]
        self.assertEqual(match.state, "verified")

    def test_422_unknown_commit_is_failed_not_inconclusive(self):
        with patch.object(verify_public_source, "_api_get", side_effect=self._http_error(422)):
            checks, sha = verify_public_source.check_commit_identity("o", "r", "f" * 40, None)
        self.assertIsNone(sha)
        self.assertEqual(checks[0].state, "failed")

    def test_api_get_passes_422_through_and_wraps_403(self):
        import urllib.error
        for code, expected in ((422, urllib.error.HTTPError), (403, verify_public_source.NotInspected)):
            with patch.object(verify_public_source.urllib.request, "urlopen", side_effect=self._http_error(code)):
                with self.assertRaises(expected):
                    verify_public_source._api_get("/repos/o/r/commits/x")

    def test_license_lookup_non_404_is_not_inspected(self):
        with patch.object(verify_public_source, "_api_get", side_effect=self._http_error(422)):
            result = verify_public_source.check_license("o", "r", "a" * 40)
        self.assertEqual(result.state, "not_inspected")


class QuotePathTests(unittest.TestCase):
    def test_fragment_character_is_percent_encoded(self):
        self.assertEqual(verify_public_source._quote_path("release#1"), "release%231")

    def test_slash_is_preserved_for_branch_names(self):
        self.assertEqual(
            verify_public_source._quote_path("claude/new-session-e8frjc"),
            "claude/new-session-e8frjc",
        )


class RefPinningTests(unittest.TestCase):
    """verify_repo_ref must check the resolved commit, not silently fall back
    to whatever the default branch currently contains."""

    def test_license_and_workflow_checks_use_the_resolved_sha_not_the_raw_ref(self):
        commit_obj = {
            "sha": "b" * 40,
            "commit": {
                "author": {"email": "ok@users.noreply.github.com"},
                "committer": {"email": "ok@users.noreply.github.com"},
            },
        }
        requested_paths = []

        def fake_api_get(path):
            requested_paths.append(path)
            if "/commits/" in path:
                return commit_obj
            if "/license" in path:
                return {"license": {"spdx_id": "MIT"}}
            if "/contents/.github/workflows" in path:
                return []
            raise AssertionError(f"unexpected path: {path}")

        with patch.object(verify_public_source, "_api_get", side_effect=fake_api_get):
            report = verify_public_source.verify_repo_ref("OceanMail/oceanmail-station@main")

        self.assertEqual(report.overall(), "verified")
        non_commit_paths = [p for p in requested_paths if "/commits/" not in p]
        self.assertTrue(non_commit_paths, "expected license/workflow requests to have been made")
        for path in non_commit_paths:
            self.assertIn(f"ref={'b' * 40}", path, f"expected the resolved SHA in {path!r}, not the raw ref 'main'")

    def test_unresolved_commit_marks_license_and_workflows_not_inspected_without_a_default_branch_check(self):
        requested_paths = []

        def fake_api_get(path):
            requested_paths.append(path)
            raise verify_public_source.NotInspected("simulated network failure")

        with patch.object(verify_public_source, "_api_get", side_effect=fake_api_get):
            report = verify_public_source.verify_repo_ref("OceanMail/oceanmail-station@main")

        self.assertEqual(report.overall(), "not_inspected")
        by_name = {c.name: c for c in report.checks}
        self.assertEqual(by_name["license_present"].state, "not_inspected")
        self.assertEqual(by_name["workflows"].state, "not_inspected")
        self.assertEqual(len(requested_paths), 1, "must not fall back to checking the default branch")

    def test_ref_containing_a_hash_is_percent_encoded_in_the_commit_lookup_path(self):
        requested_paths = []

        def fake_api_get(path):
            requested_paths.append(path)
            raise verify_public_source.NotInspected("stop after first call")

        with patch.object(verify_public_source, "_api_get", side_effect=fake_api_get):
            verify_public_source.check_commit_identity("OceanMail", "oceanmail-station", "release#1", None)

        self.assertEqual(len(requested_paths), 1)
        self.assertIn("release%231", requested_paths[0])
        self.assertNotIn("release#1", requested_paths[0])


class MalformedResponseTests(unittest.TestCase):
    """A successful (2xx) but unexpectedly-shaped response must classify as
    not_inspected, not crash the whole utility with an uncaught AssertionError."""

    def test_non_dict_commit_response_is_not_inspected(self):
        with patch.object(verify_public_source, "_api_get", return_value=["not", "a", "dict"]):
            checks, sha = verify_public_source.check_commit_identity(
                "OceanMail", "oceanmail-station", "main", None
            )
        self.assertIsNone(sha)
        self.assertEqual(checks[0].state, "not_inspected")

    def test_non_dict_license_response_is_not_inspected(self):
        with patch.object(verify_public_source, "_api_get", return_value=["not", "a", "dict"]):
            result = verify_public_source.check_license("OceanMail", "oceanmail-station", "b" * 40)
        self.assertEqual(result.state, "not_inspected")

    def test_non_list_workflow_listing_response_is_not_inspected(self):
        with patch.object(verify_public_source, "_api_get", return_value={"not": "a list"}):
            checks = verify_public_source.check_workflows("OceanMail", "oceanmail-station", "b" * 40)
        self.assertEqual(checks[0].state, "not_inspected")

    def test_non_dict_workflow_file_response_is_not_inspected(self):
        def fake_api_get(path):
            if path.endswith("/workflows?ref=" + "b" * 40):
                return [{"name": "ci.yml"}]
            return ["not", "a", "dict"]

        with patch.object(verify_public_source, "_api_get", side_effect=fake_api_get):
            checks = verify_public_source.check_workflows("OceanMail", "oceanmail-station", "b" * 40)
        self.assertEqual(checks[0].state, "not_inspected")


class ApiGetDecodeTests(unittest.TestCase):
    """_api_get must never let a raw transport-level exception escape as
    anything other than NotInspected — see MalformedResponseTests for the
    response-shape half of the same invariant."""

    def test_non_utf8_response_body_is_not_inspected_not_a_crash(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc_info):
                return False

            def read(self):
                return b"\xff\xfe not valid utf-8"

        with patch.object(verify_public_source.urllib.request, "urlopen", return_value=FakeResponse()):
            with self.assertRaises(verify_public_source.NotInspected):
                verify_public_source._api_get("/repos/OceanMail/oceanmail-station/commits/main")


class DroppedConnectionTests(unittest.TestCase):
    """A connection that fails at any point is inconclusive, not a crash."""

    def test_errors_from_opening_or_reading_are_not_inspected(self):
        errors = (
            ConnectionResetError("reset"),
            TimeoutError("timed out"),
            http.client.IncompleteRead(b"{"),
            http.client.RemoteDisconnected("closed"),
            http.client.BadStatusLine("?"),
        )

        class Response:
            def __init__(self, error):
                self.error = error

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def read(self):
                raise self.error

        for error in errors:
            for where, mocked in (("open", {"side_effect": error}), ("read", {"return_value": Response(error)})):
                with self.subTest(error=type(error).__name__, where=where):
                    with patch.object(verify_public_source.urllib.request, "urlopen", **mocked):
                        report = verify_public_source.verify_repo_ref("OceanMail/oceanmail-station@main")
                    self.assertEqual(report.overall(), "not_inspected")


class MalformedFieldTests(unittest.TestCase):
    NOREPLY = "1+a@users.noreply.github.com"

    def test_missing_or_null_identity_is_not_inspected(self):
        person = {"email": self.NOREPLY}
        for commit in (
            None,
            "text",
            {"author": None, "committer": None},
            {"author": None, "committer": person},
            {"author": person, "committer": None},
            {"author": person, "committer": {"email": 7}},
            {"author": person},
        ):
            with self.subTest(commit=commit):
                result = verify_public_source.check_commit_identity_policy({"sha": "a" * 40, "commit": commit})
                self.assertEqual(result.state, "not_inspected")

    def test_a_prohibited_address_fails_even_when_the_other_is_missing(self):
        commit = {"author": None, "committer": {"email": "jane@example.com"}}
        result = verify_public_source.check_commit_identity_policy({"sha": "a" * 40, "commit": commit})
        self.assertEqual(result.state, "failed")

    def test_license_entry_of_another_type_does_not_crash(self):
        with patch.object(verify_public_source, "_api_get", return_value={"license": "AGPL"}):
            result = verify_public_source.check_license("o", "r", "main")
        self.assertEqual(result.state, "verified")
        self.assertIn("unknown", result.detail)

    def _workflow_states(self, entry, file_info):
        with patch.object(verify_public_source, "_api_get", side_effect=[[entry], file_info]):
            return [r.state for r in verify_public_source.check_workflows("o", "r", "main")]

    def test_unreadable_workflow_file_is_not_inspected(self):
        entry = {"name": "ci.yml"}
        for file_info in (
            {"encoding": "base64"},
            {"encoding": "base64", "content": None},
            {"encoding": "base64", "content": "%%%"},
            {"encoding": "base64", "content": "abc"},
            {"encoding": "base64", "content": base64.b64encode(b"\xff\xfeo\x00n\x00").decode()},
        ):
            with self.subTest(file_info=file_info):
                self.assertEqual(self._workflow_states(entry, file_info), ["not_inspected"])

    def test_line_wrapped_content_is_read(self):
        text = b"on: push\njobs:\n  t:\n    runs-on: ubuntu-24.04\n"
        file_info = {"encoding": "base64", "content": base64.encodebytes(text).decode()}
        self.assertEqual(self._workflow_states({"name": "ci.yml"}, file_info), ["verified"])

    def test_entry_without_a_usable_name_is_not_inspected(self):
        for entry in ({}, {"name": None}, {"name": 3}):
            with self.subTest(entry=entry):
                self.assertEqual(self._workflow_states(entry, None), ["not_inspected"])


class ForbiddenNameTests(unittest.TestCase):
    def test_archive_suffix_is_refused(self):
        with self.assertRaises(ValueError):
            verify_public_source.refuse_if_forbidden_name("example-org", "example-archive")

    def test_prototype_suffix_is_refused(self):
        with self.assertRaises(ValueError):
            verify_public_source.refuse_if_forbidden_name("example-org", "example-prototype")

    def test_bempic_prefix_is_refused(self):
        with self.assertRaises(ValueError):
            verify_public_source.refuse_if_forbidden_name("example-org", "bempic-example")

    def test_active_repository_is_permitted(self):
        verify_public_source.refuse_if_forbidden_name("OceanMail", "oceanmail-station")

    def test_this_check_runs_before_any_network_access(self):
        # verify_repo_ref must reject a forbidden name without ever reaching
        # a network call — this is what lets this test run with no network
        # access at all and still exercise the real entry point.
        with self.assertRaises(ValueError):
            verify_public_source.verify_repo_ref("example-org/example-archive@main")

    def test_a_target_that_hides_its_name_is_refused_before_any_request(self):
        targets = (
            "OceanMail/x-archive/@main",
            "OceanMail/x-archive/",
            "OceanMail/x-archive.git@main",
            "OceanMail/x-archive?a@main",
            "OceanMail/x-archive @main",
            "OceanMail/sub/x-archive@main",
            "OceanMail/../x@main",
            "/x@main",
            "OceanMail/@main",
            "OceanMail/ok@",
            "OceanMail/ok@../../x-archive/commits/main",
            "OceanMail/ok@/main",
            "OceanMail/ok@main/",
        )
        for target in targets:
            with self.subTest(target), patch.object(verify_public_source, "_api_get") as api_get:
                with self.assertRaises(ValueError):
                    verify_public_source.verify_repo_ref(target)
                api_get.assert_not_called()


class CheckResultTests(unittest.TestCase):
    def test_invalid_state_is_rejected_at_construction(self):
        with self.assertRaises(ValueError):
            verify_public_source.CheckResult("x", "passing", "not a real state")


if __name__ == "__main__":
    unittest.main()
