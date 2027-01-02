#!/usr/bin/env python3
"""Assemble the folder template.yaml deploys (CodeUri: build/lambda) for all three Lambdas. Calls no AWS service.

    python package_lambda.py                  # x86_64, Python 3.13
    python package_lambda.py --arch arm64     # then deploy with the Architecture parameter set to arm64
    python package_lambda.py --sent-archive   # build/sent-archive instead, for sent-archive-template.yaml
    python package_lambda.py --feedback       # build/feedback instead, for feedback-lambda-template.yaml
    python package_lambda.py --registration   # build/registration instead, for registration-template.yaml

It copies the modules the handlers import (an allow-list, so race_check.py stays out) and dictionary.source.json, then installs PyJWT and cryptography as Linux wheels for the Lambda runtime. pip
reaches PyPI. boto3 comes with the Lambda runtime; confluent-kafka belongs to the forwarder and segno to sign_ins.py, not these functions.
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
REQUEST_SCHEMA = os.path.join(REPO, "artifacts", "forms", "trustedsender-request-response.schema.json")   # request_routes reads it
# What app, authorizer, oauth_tokens, sign_in and applier_app import, found by importing them.
MODULES = {SERVICE: ["activity", "agents", "authorizer", "carry_out", "complaints", "dynamodb_store", "event_actions", "held_mail", "idmint", "limits", "message_state", "messages", "oauth_clients", "oauth_tokens", "onboarding",
                     "permissions", "policy_adapter", "policy_stores", "preferences", "registered_addresses", "registry", "representation_store", "request_desk", "safe_copy", "schema_check", "sign_in", "sign_in_tickets", "stored_mail", "totp", "trusted_sender_service"],
           PREFS: ["activity_routes", "address_routes", "agent_routes", "api_router", "app", "classify_routes", "limit_routes", "message_routes", "policy_routes", "preference_routes", "request_routes"],
           GATE: ["applier_app", "mailmanager_policy_adapter"]}
# What sent_archive imports. Its two libraries are pure Python, so one folder runs on either architecture; dkimpy is
# published as source only, so pip builds it here.
INTAKE = os.path.join(REPO, "code", "EmailAnalysis", "intake")
ARCHIVE_MODULES = {INTAKE: ["sent_archive", "sns_intake"], os.path.dirname(INTAKE): ["trust_classifier"],
                   SERVICE: ["dynamodb_store", "idmint", "sent_log", "trusted_sender_service"]}
ARCHIVE_REQUIREMENTS = ["dkimpy", "dnspython"]
# What feedback_log imports. No library beyond what the Lambda runtime has.
FEEDBACK_MODULES = {INTAKE: ["feedback_log", "sns_intake"],
                    SERVICE: ["dynamodb_send_store", "dynamodb_store", "idmint", "registry", "safe_copy", "sent_log", "stops", "transport_adapter", "trusted_sender_service"]}
# What registration_handler, confirm_handler and notice_handler import. The email template and its manifest keep their places relative to each other.
REGISTRATION_MODULES = {SERVICE: ["carry_out", "confirm_handler", "dynamodb_send_store", "dynamodb_store", "held_mail", "host_notice", "idmint", "limits", "message_state", "notice_handler", "notices",
                                  "policy_adapter", "preferences", "registration_handler", "registration_intake",
                                  "registered_addresses", "registry", "safe_copy", "sent_log", "sign_in_link", "sign_in_tickets", "stops", "transport_adapter", "trusted_sender_service", "verification"],
                        os.path.join(REPO, "code", "TransFormeR"): ["form_render", "page_parts", "template_render"]}
REGISTRATION_FILES = ["code/data-dictionary/manifests/template-registration-confirm-request@1.0.0.manifest.json",
                      "artifacts/templates/registration-confirm-request.html",
                      "code/data-dictionary/manifests/template-sign-in-link-request@1.0.0.manifest.json", "artifacts/templates/sign-in-link-request.html",
                      "code/data-dictionary/manifests/template-message-held-notice@1.0.0.manifest.json", "artifacts/templates/message-held-notice.html"]
PLATFORM = {"x86_64": "manylinux2014_x86_64", "arm64": "manylinux2014_aarch64"}
# --no-input: with --quiet, a question would wait for an answer that nobody knows is asked for. The time limits are for each try
PIP = [sys.executable, "-m", "pip", "install", "--quiet", "--no-input", "--disable-pip-version-check", "--timeout", "20", "--retries", "3"]
SKIP_REQUIREMENTS = {"boto3", "confluent-kafka", "segno"}


def requirements() -> list[str]:
    out = []
    with open(os.path.join(SERVICE, "requirements.txt"), encoding="utf-8") as f:
        for line in f:
            req = line.split("#", 1)[0].strip()
            if req and req.split("[")[0].split("=")[0].split("<")[0].split(">")[0].lower() not in SKIP_REQUIREMENTS:
                out.append(req)
    return out


def copy_modules(modules: dict, out: str) -> None:
    """A fresh folder holding the modules and the dictionary."""
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    for folder, names in modules.items():
        for name in names:
            shutil.copy2(os.path.join(folder, name + ".py"), os.path.join(out, name + ".py"))
    shutil.copy2(DICTIONARY, os.path.join(out, "dictionary.source.json"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch", choices=sorted(PLATFORM), default="x86_64")
    ap.add_argument("--python-version", default="3.13", help="the Lambda runtime's version (template.yaml says python3.13)")
    ap.add_argument("--sent-archive", action="store_true", help="build the Lambda that logs archived sent mail")
    ap.add_argument("--feedback", action="store_true", help="build the Lambda that logs bounces, complaints and deliveries")
    ap.add_argument("--registration", action="store_true", help="build the Lambdas behind the registration pages")
    ap.add_argument("--out", help="default: a folder in build/, next to this file")
    args = ap.parse_args(argv)
    args.out = args.out or os.path.join(HERE, "build", "registration" if args.registration else "feedback" if args.feedback else "sent-archive" if args.sent_archive else "lambda")
    if args.registration:
        copy_modules(REGISTRATION_MODULES, args.out)
        for name in REGISTRATION_FILES:
            target = os.path.join(args.out, *name.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(os.path.join(REPO, *name.split("/")), target)
        print(f"{args.out}: {len(os.listdir(args.out))} entries")
        return 0
    if args.feedback:
        copy_modules(FEEDBACK_MODULES, args.out)
        print(f"{args.out}: {len(os.listdir(args.out))} entries")
        return 0
    copy_modules(ARCHIVE_MODULES if args.sent_archive else MODULES, args.out)
    if args.sent_archive:
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", args.out, "--no-deps", "--no-compile",
                        *ARCHIVE_REQUIREMENTS], check=True)
        print(f"{args.out}: {len(os.listdir(args.out))} entries")
        return 0
    shutil.copy2(REQUEST_SCHEMA, args.out)
    print("Downloading the libraries. This can take a few minutes.", flush=True)
    subprocess.run([*PIP, "--target", args.out,
                    "--platform", PLATFORM[args.arch], "--implementation", "cp", "--python-version", args.python_version,
                    "--only-binary=:all:", "--upgrade", *requirements()], check=True)
    print(f"{args.out}: {len(os.listdir(args.out))} entries for {args.arch}, Python {args.python_version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
