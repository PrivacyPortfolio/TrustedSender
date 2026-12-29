"""rules_archive.py against a mocked S3."""
import hashlib
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

try:
    import boto3
    from moto import mock_aws
    import rules_archive as ra
except ImportError:  # pragma: no cover
    boto3 = None

BUCKET = "trustedsender-rules-test"


@unittest.skipIf(boto3 is None, "boto3 or moto is not available")
class Archive(unittest.TestCase):
    def setUp(self):
        self.mock = mock_aws(); self.mock.start()
        self.s3 = boto3.client("s3", region_name="us-east-1")
        self.s3.create_bucket(Bucket=BUCKET)
        self.s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        self.archive = ra.S3RulesArchive(self.s3, BUCKET)

    def tearDown(self):
        self.mock.stop()

    @staticmethod
    def doc(text=b'{"lists":[],"ownDomains":["host.example"]}'):
        return hashlib.sha256(text).hexdigest(), text

    def test_the_document_is_kept_under_its_hash(self):
        sha, body = self.doc()
        self.archive(sha, body)
        got = self.s3.get_object(Bucket=BUCKET, Key=f"rules/{sha}.json")["Body"].read()
        self.assertEqual(got, body)

    def test_keeping_it_twice_writes_one_version(self):
        sha, body = self.doc()
        self.archive(sha, body)
        self.archive(sha, body)
        versions = self.s3.list_object_versions(Bucket=BUCKET, Prefix="rules/")["Versions"]
        self.assertEqual(len(versions), 1)

    def test_a_document_that_does_not_match_its_name_is_refused(self):
        sha, body = self.doc()
        for bad_sha, bad_body in ((sha, body + b" "), ("0" * 64, body), ("../x", body), ("", body)):
            with self.assertRaises(ra.ArchiveError):
                self.archive(bad_sha, bad_body)
        self.assertNotIn("Contents", self.s3.list_objects_v2(Bucket=BUCKET))

    def test_a_failure_to_keep_it_is_an_error_not_silence(self):
        sha, body = self.doc()
        with self.assertRaises(ra.ArchiveError):
            ra.S3RulesArchive(self.s3, "no-such-bucket")(sha, body)

    def test_the_prefix_must_end_with_a_slash(self):
        with self.assertRaises(ValueError):
            ra.S3RulesArchive(self.s3, BUCKET, "rules")


if __name__ == "__main__":
    unittest.main()
