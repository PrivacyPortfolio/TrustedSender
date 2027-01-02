"""what_is_here.py: it explains every part that matters, only reads, shows nothing private, and gives no command for a change that loses something."""
import contextlib
import glob
import io
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SAM = os.path.join(HERE, "..", "..", "sam")
sys.path.insert(0, SAM)
import what_is_here as w  # noqa: E402

NUMBER = "1" * 12
TABLE, FUNCTION, ROLE, API = "AWS::DynamoDB::Table", "AWS::Lambda::Function", "AWS::IAM::Role", "AWS::ApiGatewayV2::Api"


class Aws:
    """Stands in for both clients, gives one row to a page, and remembers what was called."""
    def __init__(self):
        self.called, self.status, self.index, self.items = [], "UPDATE_COMPLETE", "ACTIVE", {"ts-events-EventsTable-A": 3, "ts-api-RequestsTable-B": 1}
        self.size, self.changes, self.sets = {}, [], [("old", "AVAILABLE", 1), ("new", "AVAILABLE", 2), ("newest", "OBSOLETE", 3)]
        self.stacks = [("ts-events", "TrustedSender event log: a table"), ("ts-api", "TrustedSender Preferences API: HTTP API"), ("shop", "Somebody else's"), ("bare", None)]
        self.parts = {"ts-events": [("EventsTable", TABLE, "ts-events-EventsTable-A")],
                      "ts-api": [("RequestsTable", TABLE, "ts-api-RequestsTable-B"), ("ApiFunction", FUNCTION, "f"), ("ApiRole", ROLE, f"arn:aws:iam::{NUMBER}:role/x"),
                                 ("PolicyBucket", "AWS::S3::Bucket", f"b-{NUMBER}")]}

    def client(self, name):
        return self

    def __getattr__(self, name):
        def call(**args):
            self.called.append((name, args))
            return getattr(self, "_" + name)(**args)
        if name.startswith("_"):
            raise AttributeError(name)
        return call

    def _page(self, key, rows, token):
        n = int(token or 0)
        return {key: rows[n:n + 1], **({"NextToken": str(n + 1)} if n + 1 < len(rows) else {})}

    def _describe_stacks(self, NextToken=None):
        return self._page("Stacks", [{"StackName": n, "StackStatus": self.status, **({"Description": d} if d else {})} for n, d in self.stacks], NextToken)

    def _list_stack_resources(self, StackName, NextToken=None):
        return self._page("StackResourceSummaries", [{"LogicalResourceId": a, "ResourceType": b, "PhysicalResourceId": c} for a, b, c in self.parts[StackName]], NextToken)

    def _describe_table(self, TableName):
        index = {"GlobalSecondaryIndexes": [{"IndexName": "about-index", "IndexStatus": self.index}]} if "Events" in TableName else {}
        return {"Table": {"ItemCount": self.size.get(TableName, 0), "TableArn": f"arn:aws:dynamodb:x:{NUMBER}:table/x", **index}}

    def _scan(self, TableName, Select, ExclusiveStartKey=None):
        n = (ExclusiveStartKey or {"n": 0})["n"] + 1
        return {"Count": 1, **({"LastEvaluatedKey": {"n": n}} if n < self.items[TableName] else {})}

    def _list_change_sets(self, StackName, NextToken=None):
        rows = self.sets if StackName == "ts-api" and self.changes else []
        return self._page("Summaries", [{"ChangeSetName": a, "ExecutionStatus": b, "CreationTime": c} for a, b, c in rows], NextToken)

    def _describe_change_set(self, StackName, ChangeSetName, NextToken=None):
        assert ChangeSetName == "new"
        return self._page("Changes", [{"ResourceChange": {"Action": a, "LogicalResourceId": n, "ResourceType": t, **({"Replacement": r} if r else {})}}
                                      for a, n, t, r in self.changes], NextToken)


class What(unittest.TestCase):
    def setUp(self):
        self.aws = Aws()

    def says(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            w.main(list(args), session=self.aws)
        return out.getvalue()

    def test_every_part_that_matters_is_explained(self):
        found = set()
        for path in glob.glob(os.path.join(SAM, "*template.yaml")):
            with open(path, encoding="utf-8") as f:
                found |= {n for n, t in re.findall(r"^  (\w+):.*\n(?:    .*\n|\n)*?    Type: (AWS::\S+)", f.read(), re.M) if t in w.KINDS}
        self.assertIn("EventsTable", found)
        self.assertGreater(len(found), 20)
        self.assertEqual(found, set(w.PURPOSE))

    def test_each_template_can_be_told_apart(self):
        files = [os.path.basename(p) for p in glob.glob(os.path.join(SAM, "*template.yaml"))]
        self.assertEqual(sorted(w.templates().values()), sorted(files))
        self.assertEqual(w.templates()["Preferences API"], "template.yaml")

    def test_it_shows_real_names_purposes_and_numbers(self):
        said = self.says()
        for words in ("ts-events-EventsTable-A, 3 entries", "ts-api-RequestsTable-B, 1 entry", "the diary", "index about-index: ready", "1 small parts", "No change is waiting"):
            self.assertIn(words, said)
        self.assertNotIn("shop", said)
        self.assertIn("registration (registration-template.yaml)", said.split("Not here")[1])
        self.assertNotIn("event log (", said.split("Not here")[1])

    def test_it_only_reads_and_takes_no_entry_out_of_a_table(self):
        self.aws.changes = [("Modify", "ApiFunction", FUNCTION, "False")]
        self.says()
        self.assertEqual([n for n, _ in self.aws.called if not n.startswith(("describe_", "list_", "scan"))], [])
        self.assertTrue(all(a["Select"] == "COUNT" for n, a in self.aws.called if n == "scan"))

    def test_no_account_number_and_no_arn(self):
        self.aws.parts["ts-api"].append(("RequestsTable2", TABLE, f"t-{NUMBER}"))
        self.aws.items[f"t-{NUMBER}"] = 1
        self.aws.changes = [("Remove", f"arn:aws:x:{NUMBER}:y", FUNCTION, None)]
        said = self.says()
        self.assertIn("t-(account)", said)
        self.assertNotRegex(said, r"\d{12}|arn:")

    def test_a_big_table_is_not_read_through(self):
        self.aws.size["ts-events-EventsTable-A"] = 2_000_000
        self.assertIn("about 2,000,000 entries", self.says())
        self.assertNotIn("ts-events-EventsTable-A", [a.get("TableName") for n, a in self.aws.called if n == "scan"])
        self.aws.size, self.aws.items["ts-events-EventsTable-A"] = {}, 10 ** 9          # AWS's own number is hours old
        self.assertIn("more than 10,000 entries", self.says())

    def test_a_change_that_loses_nothing_gets_its_command(self):
        self.aws.changes = [("Add", "SignInFunction", FUNCTION, None), ("Modify", "HttpApi", API, "False"), ("Modify", "ApiPermission", "AWS::Lambda::Permission", "True")]
        said = self.says()
        self.assertIn("aws cloudformation execute-change-set --stack-name ts-api --change-set-name new\n", said)
        self.assertIn("add SignInFunction: signs TrustedSenders in", said)
        self.assertNotIn("STOP", said)

    def test_a_change_that_could_lose_something_gets_none(self):
        for change, words in ((("Remove", "ApiRole", ROLE, None), "ApiRole would be removed"), (("Modify", "HttpApi", API, "True"), "HttpApi would be replaced"),
                              (("Modify", "RequestsTable", TABLE, "Conditional"), "RequestsTable might be replaced"), (("Dynamic", "ApiRole", ROLE, None), "AWS says Dynamic"),
                              *((("Modify", "X", t, "True"), "X would be replaced") for t, kind in w.KINDS.items() if kind in w.KEEP)):
            self.aws.changes = [("Add", "SignInFunction", FUNCTION, None), change]
            said = self.says()
            self.assertIn(words, said)
            self.assertIn("STOP", said)
            self.assertNotIn("execute-change-set", said)

    def test_it_waits_for_an_index_in_another_stack(self):
        self.aws.changes, self.aws.index = [("Modify", "ApiFunction", FUNCTION, "False")], "CREATING"
        for args in ((), ("--stack", "ts-api")):
            said = self.says(*args)
            self.assertIn("about-index is not ready yet", said)
            self.assertNotIn("execute-change-set", said)

    def test_what_state_a_stack_is_in(self):
        for status, words in (("UPDATE_IN_PROGRESS", "being changed now"), ("UPDATE_ROLLBACK_COMPLETE", "the last change failed"), ("UPDATE_ROLLBACK_FAILED", "AWS says UPDATE_ROLLBACK_FAILED"), ("CREATE_COMPLETE", "not changed since")):
            self.aws.status = status
            self.assertIn(words, self.says())

    def test_no_command_while_a_stack_is_not_at_rest(self):
        self.aws.changes = [("Modify", "ApiFunction", FUNCTION, "False")]
        for status in ("UPDATE_IN_PROGRESS", "UPDATE_ROLLBACK_FAILED", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"):
            self.aws.status = status
            self.assertNotIn("execute-change-set", self.says())
        self.aws.status = "UPDATE_ROLLBACK_COMPLETE"
        self.assertIn("execute-change-set", self.says())

    def test_one_stack_only_and_one_that_is_not_there(self):
        said = self.says("--stack", "ts-api")
        self.assertNotIn("the diary", said)
        with self.assertRaisesRegex(SystemExit, "no TrustedSender stack x here.*ts-api, ts-events"):
            self.says("--stack", "x")


if __name__ == "__main__":
    unittest.main()
