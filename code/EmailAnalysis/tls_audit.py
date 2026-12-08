#!/usr/bin/env python3
"""
tls_audit.py -- vendor-independent audit of the TLS an SMTP server (your MX) will accept, saved as evidence.

    python tls_audit.py --host <mx-hostname>                      # audit one server on port 25
    python tls_audit.py --domain yo-ai.ai                          # audit every MX of a domain
    python tls_audit.py --host H --rcpt craig-erickson@yo-ai.ai    # also probe a plaintext session (no mail is sent)
    python tls_audit.py --host H --min 1.2 --s3 s3://bucket/evidence/ --testssl

Needs: the `openssl` command, Python 3.9+. Optional: dnspython (for --domain), boto3 (for --s3), testssl.sh.
It knows nothing about Mail Manager, Google or any other vendor: it only talks SMTP and TLS to a host.

WHAT IT CHECKS
  1. STARTTLS is offered.
  2. For each of TLS 1.0, 1.1, 1.2, 1.3 separately: does the server complete a handshake?
     (Uses `openssl s_client -starttls smtp`; a local OpenSSL that cannot offer an old version is
      reported as "not-testable", never as "refused".)
  3. The certificate: verified against the system trust store with hostname checking, plus its SHA-256 fingerprint.
  4. Plaintext probe (--rcpt): EHLO, MAIL FROM, RCPT TO with NO TLS. DATA is never sent, so no mail can be created.
     A server that decides only after DATA will answer 250 here: reported as inconclusive, not as a pass.

EVIDENCE
  Writes evidence/tls-audit-<UTC time>-<host>-<port>.json plus a .sha256 file next to it (and optionally copies
  both to S3 with an S3-verified SHA-256 checksum). The report records the tool version, UTC time, local
  OpenSSL version, the commands' raw output excerpts and the policy verdict. Results describe the network
  path from where you ran it. Keep the files; re-run on a schedule and after any gate change.

EXIT CODE  0 = policy met, 1 = violation, 2 = could not audit.
"""
import argparse
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
from datetime import datetime, timezone

VERSION = "0.1"
PROTOCOLS = [("TLS 1.0", "-tls1", 10), ("TLS 1.1", "-tls1_1", 11), ("TLS 1.2", "-tls1_2", 12), ("TLS 1.3", "-tls1_3", 13)]
LOCAL_LIMIT = re.compile(r"no protocols available|unknown option|unsupported option|Unrecognized option", re.I)
REFUSAL = re.compile(r"(alert [a-z ]+|handshake failure|wrong version number|connection reset|unexpected eof|"
                     r"SSL routines[^\n]*|didn't find starttls)", re.I)


def now():
    return datetime.now(timezone.utc)


def run_openssl_version():
    try:
        return subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as exc:
        return f"unavailable ({exc})"


def s_client(host, port, flag, timeout):
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-starttls", "smtp", "-servername", host, flag]
    if flag in ("-tls1", "-tls1_1"):
        cmd += ["-cipher", "ALL:@SECLEVEL=0"]  # let a modern OpenSSL even attempt the old protocols
    try:
        p = subprocess.run(cmd, input=b"QUIT\r\n", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"result": "error", "detail": "timeout", "command": " ".join(cmd)}
    except FileNotFoundError:
        return {"result": "error", "detail": "openssl not found", "command": " ".join(cmd)}
    out = (p.stdout + b"\n" + p.stderr).decode("utf-8", "replace")
    ok = re.search(r"New, (TLSv[\d.]+), Cipher is (\S+)", out)
    res = {"command": " ".join(cmd), "excerpt": out[-1800:]}
    if ok:
        res.update(result="accepted", negotiated=ok.group(1), cipher=ok.group(2))
    elif LOCAL_LIMIT.search(out):
        res.update(result="not-testable", detail=LOCAL_LIMIT.search(out).group(0))
    else:
        m = REFUSAL.search(out)
        res.update(result="refused", detail=m.group(1) if m else "handshake did not complete")
    return res


def python_tls(host, port, timeout):
    info = {}
    s = smtplib.SMTP(host, port, timeout=timeout)
    s.ehlo()
    info["banner"] = (s.ehlo_resp or b"").decode("utf-8", "replace").splitlines()[:1]
    info["extensions"] = sorted(s.esmtp_features.keys())
    info["starttls_offered"] = s.has_extn("starttls")
    if not info["starttls_offered"]:
        s.close()
        return info
    try:
        s.starttls(context=ssl.create_default_context())
        info["certificate_verified"] = True
    except ssl.SSLCertVerificationError as exc:
        info["certificate_verified"] = False
        info["verify_error"] = str(exc)
        s.close()
        s = smtplib.SMTP(host, port, timeout=timeout)
        s.ehlo()
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s.starttls(context=ctx)
    sock = s.sock
    info["negotiated"], info["cipher"] = sock.version(), sock.cipher()[0]
    info["certificate_sha256"] = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
    if info["certificate_verified"]:
        cert = sock.getpeercert()
        info["certificate"] = {
            "subject": [x for t in cert.get("subject", ()) for x in t],
            "issuer": [x for t in cert.get("issuer", ()) for x in t],
            "not_after": cert.get("notAfter"),
            "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
        }
    try:
        s.quit()
    except Exception:
        pass
    return info


def plaintext_probe(host, port, rcpt, timeout):
    out = {"performed": True, "rcpt": rcpt}
    try:
        s = smtplib.SMTP(host, port, timeout=timeout)
        s.ehlo()
        code, msg = s.mail("tls-audit@example.invalid")
        out["mail_from"] = {"code": code, "reply": msg.decode("utf-8", "replace")[:120]}
        if code >= 400:
            out["interpretation"] = "refused at MAIL FROM before any TLS"
        else:
            code, msg = s.rcpt(rcpt)
            out["rcpt_to"] = {"code": code, "reply": msg.decode("utf-8", "replace")[:120]}
            out["interpretation"] = ("refused at RCPT TO" if code >= 400 else
                                     "accepted at RCPT TO: the server may decide after DATA; INCONCLUSIVE")
            s.rset()
        try:
            s.quit()
        except Exception:
            pass
    except (smtplib.SMTPException, OSError) as exc:
        out["interpretation"] = f"refused or closed the connection: {type(exc).__name__}"
    return out


def audit(host, port, min_rank, rcpt, timeout, require_valid_cert):
    report = {"host": host, "port": port}
    try:
        report["smtp_tls"] = python_tls(host, port, timeout)
    except (smtplib.SMTPException, OSError) as exc:
        report["error"] = f"could not connect or speak SMTP: {exc}"
        report["policy"] = {"passed": False, "violations": ["audit could not run"], "warnings": []}
        return report
    starttls = report["smtp_tls"].get("starttls_offered", False)
    protos = {}
    for name, flag, rank in PROTOCOLS:
        protos[name] = s_client(host, port, flag, timeout) if starttls else \
            {"result": "n/a", "detail": "STARTTLS not offered"}
    report["protocols"] = protos
    report["plaintext_probe"] = plaintext_probe(host, port, rcpt, timeout) if rcpt else {"performed": False}

    violations, warnings = [], []
    if not starttls:
        violations.append("STARTTLS is not offered")
    for name, _, rank in PROTOCOLS:
        r = protos[name]["result"]
        if rank < min_rank and r == "accepted":
            violations.append(f"{name} was accepted (policy minimum is TLS {min_rank / 10:.1f})")
        if rank < min_rank and r == "not-testable":
            warnings.append(f"{name} could not be tested with the local OpenSSL; test from a host that can offer it")
    if starttls and not any(protos[n]["result"] == "accepted" for n, _, rk in PROTOCOLS if rk >= min_rank):
        violations.append(f"no protocol at or above TLS {min_rank / 10:.1f} could be negotiated")
    if require_valid_cert and starttls and not report["smtp_tls"].get("certificate_verified"):
        violations.append("certificate did not verify (chain or hostname)")
    elif starttls and not report["smtp_tls"].get("certificate_verified"):
        warnings.append("certificate did not verify: " + report["smtp_tls"].get("verify_error", "")[:120])
    pp = report["plaintext_probe"]
    if pp.get("performed") and "INCONCLUSIVE" in pp.get("interpretation", ""):
        warnings.append("plaintext session reached RCPT TO; confirm with a real plaintext test message")
    report["policy"] = {"minimum_tls": f"{min_rank / 10:.1f}", "passed": not violations,
                        "violations": violations, "warnings": warnings}
    return report


def mx_hosts(domain):
    try:
        import dns.resolver
    except ImportError:
        sys.exit("pip install dnspython (needed for --domain)")
    answers = sorted((r.preference, str(r.exchange).rstrip(".")) for r in dns.resolver.resolve(domain, "MX"))
    return [h for _, h in answers]


def save_evidence(report, outdir, s3_uri):
    os.makedirs(outdir, exist_ok=True)
    stamp = datetime.fromisoformat(report["meta"]["generated_at_utc"]).strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(outdir, f"tls-audit-{stamp}-{report['host']}-{report['port']}")
    body = json.dumps(report, indent=2, sort_keys=True).encode()
    with open(base + ".json", "wb") as f:
        f.write(body)
    digest = hashlib.sha256(body).hexdigest()
    with open(base + ".json.sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(base)}.json\n")
    if s3_uri:
        import boto3
        bucket, _, prefix = s3_uri[5:].partition("/")
        s3 = boto3.client("s3")
        key = prefix.rstrip("/") + "/" + os.path.basename(base)
        s3.put_object(Bucket=bucket, Key=key + ".json", Body=body, ChecksumAlgorithm="SHA256",
                      ChecksumSHA256=base64.b64encode(hashlib.sha256(body).digest()).decode())
        s3.put_object(Bucket=bucket, Key=key + ".json.sha256", Body=f"{digest}\n".encode())
        print(f"    uploaded to s3://{bucket}/{key}.json")
    return base + ".json", digest


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--host")
    g.add_argument("--domain")
    ap.add_argument("--port", type=int, default=25)
    ap.add_argument("--min", default="1.2", choices=["1.0", "1.1", "1.2", "1.3"], help="minimum TLS version the policy allows")
    ap.add_argument("--rcpt", help="recipient for the plaintext probe (no DATA is sent)")
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--require-valid-cert", action="store_true")
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--s3", help="s3://bucket/prefix/ to copy the evidence to")
    ap.add_argument("--testssl", action="store_true", help="also run testssl.sh if it is installed")
    a = ap.parse_args()

    min_rank = int(float(a.min) * 10)
    hosts = mx_hosts(a.domain) if a.domain else [a.host]
    worst = 0
    for host in hosts:
        print(f"== {host}:{a.port}")
        rep = audit(host, a.port, min_rank, a.rcpt, a.timeout, a.require_valid_cert)
        rep["meta"] = {"tool": "tls_audit.py", "version": VERSION, "generated_at_utc": now().isoformat(),
                       "python": platform.python_version(), "platform": platform.platform(),
                       "openssl": run_openssl_version(), "from_domain": a.domain}
        if a.testssl:
            exe = shutil.which("testssl.sh") or shutil.which("testssl")
            if exe:
                p = subprocess.run([exe, "--starttls", "smtp", "--protocols", "--color", "0", f"{host}:{a.port}"],
                                   capture_output=True, text=True, timeout=300)
                rep["testssl"] = {"command": f"{exe} --starttls smtp --protocols {host}:{a.port}", "output": p.stdout[-6000:]}
            else:
                rep["testssl"] = {"note": "testssl.sh not installed"}
        pol = rep["policy"]
        for name, _, _ in PROTOCOLS:
            if "protocols" in rep:
                r = rep["protocols"][name]
                print(f"   {name}: {r['result']}" + (f" ({r.get('detail')})" if r.get("detail") else ""))
        print(f"   verdict: {'PASS' if pol['passed'] else 'FAIL'}")
        for v in pol["violations"]:
            print("   VIOLATION:", v)
        for w in pol["warnings"]:
            print("   warning:", w)
        path, digest = save_evidence(rep, a.evidence_dir, a.s3)
        print(f"   evidence: {path}\n   sha256:   {digest}")
        if "error" in rep:
            worst = max(worst, 2)
        elif not pol["passed"]:
            worst = max(worst, 1)
    sys.exit(worst)


if __name__ == "__main__":
    main()
