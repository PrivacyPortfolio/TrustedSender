"""update_api.py: it asks once, changes nothing before the yes, and never applies what loses something."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "sam")]
import test_what_is_here as base  # noqa: E402
import update_api as u  # noqa: E402

ARN = f"arn:aws:cloudformation:us-east-1:{base.NUMBER}:changeSet/new/1234"
WRITES = "execute_change_set"


class Aws(base.Aws):
    """Also the AWS command line, and an update that takes three looks."""
    def __init__(self):
        super().__init__()
        self.changes = [("Add", "SignInFunction", base.FUNCTION, None), ("Modify", "HttpApi", base.API, "False")]
        self.template = "CodeUri: s3://code-bucket/abc\nCodeUri: s3://code-bucket/def\n"
        self.parameters = {"OwnerEntityId": "ent_o", "SystemEntityId": "ent_s", "EventsTableName": "ev", "ApiRateLimit": "7"}
        self.commands, self.deploy, self.code, self.events = [], f"Run: describe-change-set --change-set-name {ARN}", 0, []
        self.after, self.updated = ["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "UPDATE_COMPLETE"], 0
        self.applied = False

    def _describe_stacks(self, NextToken=None, StackName=None):
        if StackName is None:
            return super()._describe_stacks(NextToken)
        if self.applied and self.after:
            self.status, self.updated = self.after.pop(0), 1
        return {"Stacks": [{"StackName": StackName, "StackStatus": self.status, "LastUpdatedTime": self.updated,
                            "Parameters": [{"ParameterKey": k, "ParameterValue": v} for k, v in self.parameters.items()]}]}

    def _get_template(self, StackName, TemplateStage):
        return {"TemplateBody": self.template}

    def _execute_change_set(self, StackName, ChangeSetName):
        assert (StackName, ChangeSetName) == ("ts-api", "new")
        self.applied = True

    def _describe_stack_events(self, StackName):
        return {"StackEvents": [{"LogicalResourceId": a, "ResourceStatus": b, "ResourceStatusReason": c} for a, b, c in self.events]}

    def run(self, command, **_):
        self.commands.append(command)
        out = self.deploy if "deploy" in command else "uploaded"
        return types.SimpleNamespace(returncode=self.code, stdout=out, stderr=f"denied for {ARN}" if self.code else "")


class UpdateApi(unittest.TestCase):
    def setUp(self):
        self.aws, self.settings, self.asked = Aws(), {}, []
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.package = mock.Mock(side_effect=lambda argv: print("noise"))

        def parameters(argv, session):
            path = argv[argv.index("--out") + 1]
            self.argv = argv
            with open(path, "w", encoding="utf-8") as f:
                json.dump([f"{k}={v}" for k, v in {**self.aws.parameters, **self.settings}.items()], f)
            print("Passkeys belong to host.example.\nwrote it")
        for patch in (mock.patch.object(u.package_lambda, "main", self.package), mock.patch.object(u.api_parameters, "main", parameters),
                      mock.patch.object(u.shutil, "which", lambda _: "aws"), mock.patch.object(u, "HERE", folder.name)):
            patch.start()
            self.addCleanup(patch.stop)
        os.mkdir(os.path.join(folder.name, "build"))

    def go(self, *args, answer="yes", wait=lambda s: None):
        out = io.StringIO()

        def ask(prompt):
            self.asked.append(out.getvalue())
            if isinstance(answer, BaseException):
                raise answer
            return answer
        with contextlib.redirect_stdout(out):
            self.result = u.main(list(args), session=self.aws, run=self.aws.run, ask=ask, wait=wait)
        self.said = " ".join(out.getvalue().split())
        return self.said

    def changed(self):
        return self.aws.applied

    def test_it_shows_asks_applies_and_waits_until_it_is_done(self):
        said = self.go()
        self.assertEqual((self.result, self.changed(), len(self.asked)), (0, True, 1))
        self.assertIn("add SignInFunction: signs TrustedSenders in", self.asked[0])
        self.assertIn("Nothing is removed", self.asked[0])
        self.assertIn("Done. The API is updated.", said)
        self.assertIn("first_request.py --stack ts-api --key-stack ts-capture", said)
        self.assertNotIn("noise", said)
        self.assertEqual(self.aws.after, [])

    def test_only_yes_is_yes(self):
        for answer in ("", "no", "y", "yes please"):
            self.assertIn("Nothing was changed", self.go(answer=answer))
            self.assertEqual((self.result, self.changed()), (0, False))
        self.go(answer=" YES ")
        self.assertTrue(self.changed())

    def test_before_the_yes_it_calls_nothing_that_changes_aws(self):
        self.go(answer="no")
        self.assertEqual([n for n, _ in self.aws.called if not n.startswith(("describe_", "list_", "scan", "get_template"))], [])
        package, deploy = self.aws.commands
        self.assertEqual(package[1:3] + package[5:7], ["cloudformation", "package", "--s3-bucket", "code-bucket"])
        self.assertIn("--no-execute-changeset", deploy)

    def test_what_loses_something_is_not_even_asked(self):
        for change in (("Remove", "ApiRole", base.ROLE, None), ("Modify", "HttpApi", base.API, "True"), ("Modify", "StateTable", base.TABLE, "Conditional")):
            self.aws.changes = [change]
            self.assertIn("STOPPED. I do not apply this", self.go())
            self.assertEqual((self.result, self.asked, self.changed()), (1, [], False))

    def test_an_index_or_a_stack_that_is_not_ready_stops_it_first(self):
        for name, value in (("index", "CREATING"), ("status", "UPDATE_IN_PROGRESS"), ("status", "UPDATE_ROLLBACK_FAILED")):
            self.aws = Aws()
            setattr(self.aws, name, value)
            self.assertIn("This is not the moment", self.go())
            self.assertEqual((self.aws.commands, self.package.called, self.changed()), ([], False, False))

    def test_something_that_starts_while_it_prepares_stops_it_too(self):
        real = self.aws.run

        def run(command, **k):
            self.aws.index = "CREATING"
            return real(command, **k)
        self.aws.run = run
        self.assertIn("I do not apply this", self.go())
        self.assertFalse(self.changed())

    def test_the_ids_and_the_diary_stay(self):
        for name in u.NEVER_CHANGES:
            self.settings = {name: "other"}
            self.assertIn(f"The setting {name} would change", self.go())
            self.assertEqual((self.aws.commands, self.changed()), ([], False))

    def test_nothing_to_do(self):
        self.aws.deploy = "No changes to deploy. Stack ts-api is up to date"
        self.assertIn("up to date already", self.go())
        self.assertEqual((self.result, self.asked, self.changed()), (0, [], False))

    def test_an_answer_it_does_not_understand(self):
        self.aws.deploy = "something else"
        self.assertIn("gave no name for the change", self.go())
        self.aws.deploy, self.aws.changes = Aws().deploy, []
        self.assertIn("AWS shows no changes", self.go())
        self.assertFalse(self.changed())

    def test_the_bucket(self):
        self.go("--bucket", "mine", answer="no")
        self.assertIn("mine", self.aws.commands[0])
        for template in ("nothing", "s3://one-bucket/a s3://two-bucket/b"):
            self.aws.template = template
            self.assertIn("Add --bucket", self.go())
        self.aws.template = {"Resources": {"F": {"CodeUri": "s3://code-bucket/abc"}}}
        self.assertNotIn("Add --bucket", self.go(answer="no"))

    def test_what_fails_is_said_without_an_account_number(self):
        self.aws.code = 1
        said = self.go()
        self.assertIn("AWS did not accept it: denied for (arn)", said)
        self.aws.code = 0
        self.package.side_effect = subprocess.CalledProcessError(1, "pip")
        self.assertIn("could not be downloaded", self.go())
        self.assertFalse(self.changed())

    def test_an_update_that_fails_says_what_failed_first(self):
        self.aws.after = ["UPDATE_IN_PROGRESS", "UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE"]
        self.aws.events = [("Second", "UPDATE_FAILED", "cancelled"), ("SignInFunction", "CREATE_FAILED", f"no right to {ARN}"), ("ts-api", "UPDATE_IN_PROGRESS", ""), ("Old", "CREATE_FAILED", "long ago")]
        said = self.go()
        self.assertEqual(self.result, 1)
        self.assertIn("SignInFunction: no right to (arn)", said)
        self.assertNotIn("Done", said)

    def test_one_that_never_starts_is_not_watched_for_ever(self):
        self.aws.after, waited = [], []
        self.assertIn("has not started", self.go(wait=waited.append))
        self.assertLessEqual(sum(waited), 180)

    def test_one_that_goes_on_and_on(self):
        self.aws.after, waited = ["UPDATE_IN_PROGRESS"] * 10_000, []
        self.assertIn("It is still running", self.go(wait=waited.append))
        self.assertLessEqual(sum(waited), u.AT_MOST_S)

    def test_stopping_it(self):
        self.assertIn("You stopped it", self.go(answer=KeyboardInterrupt()))
        self.assertFalse(self.changed())

    def test_the_site_is_handed_on_and_a_missing_one_is_said(self):
        self.assertIn("No site is set", self.go("--site", "https://app.host.example", "--passkey-domain", "host.example", answer="no"))
        self.assertEqual(self.argv[-4:], ["--site", "https://app.host.example", "--passkey-domain", "host.example"])
        self.settings = {"SiteOrigin": "https://app.host.example"}
        self.assertNotIn("No site is set", self.go(answer="no"))
        self.assertIn("Passkeys belong to host.example.", self.said)

    def test_no_such_stack(self):
        self.assertIn("There is no stack other here", self.go("--stack", "other"))


if __name__ == "__main__":
    unittest.main()
