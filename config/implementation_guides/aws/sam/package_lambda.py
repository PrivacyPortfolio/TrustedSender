#!/usr/bin/env python3
"""Assemble the folder template.yaml deploys (CodeUri: build/lambda) for all three Lambdas. Calls no AWS service.

    python package_lambda.py                  # x86_64, Python 3.13
    python package_lambda.py --arch arm64     # then deploy with the Architecture parameter set to arm64

It copies the modules the handlers import (an allow-list, so race_check.py and the broken trusted_sender_action.py
stay out) and dictionary.source.json, then installs PyJWT and cryptography as Linux wheels for the Lambda runtime. pip
reaches PyPI. boto3 comes with the Lambda runtime; confluent-kafka belongs to the forwarder, not these functions.
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
SERVICE = os.path.join(REPO, "code", "TrustedSenderService")
PREFS = os.path.join(REPO, "code", "TrustedSenderPreferences")
GATE = os.path.join(REPO, "config", "implementation_guides", "aws", "gate")
DICTIONARY = os.path.join(REPO, "code", "data-dictionary", "dictionary.source.json")
# What app, authorizer, oauth_tokens and applier_app import, found by importing them.
MODULES = {SERVICE: ["authorizer", "dynamodb_store", "idmint", "oauth_clients", "oauth_tokens", "onboarding",
                     "policy_adapter", "policy_stores", "representation_store", "totp", "trusted_sender_service"],
           PREFS: ["api_router", "app", "classify_routes", "policy_routes"],
           GATE: ["applier_app", "mailmanager_policy_adapter"]}
PLATFORM = {"x86_64": "manylinux2014_x86_64", "arm64": "manylinux2014_aarch64"}
SKIP_REQUIREMENTS = {"boto3", "confluent-kafka"}


def requirements() -> list[str]:
    out = []
    with open(os.path.join(SERVICE, "requirements.txt"), encoding="utf-8") as f:
        for line in f:
            req = line.split("#", 1)[0].strip()
            if req and req.split("[")[0].split("=")[0].split("<")[0].split(">")[0].lower() not in SKIP_REQUIREMENTS:
                out.append(req)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch", choices=sorted(PLATFORM), default="x86_64")
    ap.add_argument("--python-version", default="3.13", help="the Lambda runtime's version (template.yaml says python3.13)")
    ap.add_argument("--out", default=os.path.join(HERE, "build", "lambda"))
    args = ap.parse_args(argv)
    shutil.rmtree(args.out, ignore_errors=True)
    os.makedirs(args.out)
    for folder, names in MODULES.items():
        for name in names:
            shutil.copy2(os.path.join(folder, name + ".py"), os.path.join(args.out, name + ".py"))
    shutil.copy2(DICTIONARY, os.path.join(args.out, "dictionary.source.json"))
    subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", args.out,
                    "--platform", PLATFORM[args.arch], "--implementation", "cp", "--python-version", args.python_version,
                    "--only-binary=:all:", "--upgrade", *requirements()], check=True)
    print(f"{args.out}: {len(os.listdir(args.out))} entries for {args.arch}, Python {args.python_version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
