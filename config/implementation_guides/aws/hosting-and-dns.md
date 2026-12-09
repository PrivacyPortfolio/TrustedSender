# Hosting, DNS and hostnames

## Decided

- **The apex `yo-ai.ai` is canonical.** `www.yo-ai.ai` redirects to it with a 301. Today it is the other way round: Network Solutions redirects the apex to `www`, and `www` is what search engines have indexed. So the move needs 301s, updated canonical tags, `og:url` and sitemap, and a note in Search Console. Some of your agent JSON still says `http://yo-ai.ai/...`; make those `https://`.
- **DNS and registration move to Route 53.** Route 53 supports `.ai` (added January 2026). Privacy protection is not available for `.ai`, which you already knew.

## What "give the API its own hostname" means

An API is a program other programs call at a web address. By default AWS gives it a long throwaway address such as `abc123.execute-api.us-east-1.amazonaws.com`. A **custom domain** puts a name you own in front of it (`api.yo-ai.ai`), so clients, your OpenAPI file and the `x-endpoint` tags all use a stable name, and you can rebuild what is behind it without changing a single URL. It also keeps the API apart from the website.

You have two APIs with two audiences, so two names:

| API | Audience | Name | Hosting |
|---|---|---|---|
| TrustedSenderPreferencesAPI | the public: people, forms, other organizations' agents | `api.yo-ai.ai` | API Gateway custom domain, public certificate from ACM |
| Yo-AI Agent Capabilities API (your undeployed spec) | only your own agents (the internal A2A mesh) | `api.yo-ai.internal` | private, see below |

## `api.yo-ai.internal`

`.internal` is reserved for private use, so it never resolves on the public internet and is the right kind of name for an internal API. Making it work takes four things:

1. **A private hosted zone** `yo-ai.internal` in Route 53, attached to the VPC your agents run in, with an `api` record pointing at the internal endpoint.
2. **A private endpoint:** an API Gateway *private* API reached through a VPC endpoint, or an internal load balancer in front of the Lambdas.
3. **A certificate.** Public certificate authorities are not expected to issue certificates for `.internal`, so HTTPS needs your own private CA (AWS Private CA has a monthly charge; check current pricing), and every client must trust it.
4. **Your `YoAiAuthorizer`** attached as the API's authorizer, as the spec already says.

The cheaper alternative keeps the idea but uses a name under your real domain, for example `api.internal.yo-ai.ai`, resolved only inside the VPC by a private hosted zone. A normal ACM certificate then works, because the name belongs to a domain you own. If your mesh needs no private CA, that is the lower-effort path. Either way, the spec's `servers` entry is the only line that changes.

## Hostnames

| Name | Use | Points to |
|---|---|---|
| `yo-ai.ai` | site, `.well-known/agent.json`, `/schemas/` | Route 53 alias to CloudFront, private S3 origin (OAC) |
| `www.yo-ai.ai` | redirect only | alias to the same distribution, 301 to the apex |
| `api.yo-ai.ai` | TrustedSenderPreferencesAPI | API Gateway custom domain |
| apex MX | inbound mail | the Mail Manager ingress hostname, only after testing |
| `bounce.yo-ai.ai` | SES MAIL FROM | MX and SPF TXT, as `phase1_ses_identity.py` publishes them (the script uses `~all`; a stricter `-all` is your choice) |
| `inbound-test.yo-ai.ai` | the fork's test environment | MX to the test endpoint |
| `mta-sts.yo-ai.ai`, `_mta-sts`, `_smtp._tls` | TLS policy and reporting, later | CloudFront and TXT |
| `privacyportfolio.com` | its own zone, site and certificate | no coupling to the Yo-AI zone |

Do not create `mail.yo-ai.ai` as an MX host. Point the MX straight at the Mail Manager ingress hostname so an MTA-STS `mx:` line can match a certificate that validates.

## The site on CloudFront: corrections to the plan you pasted

- The `www` redirect function must compare the host to the plain text `www.yo-ai.ai`. The pasted version contained a markdown link inside the code, which would never match.
- Keep the query string in the redirect, not just the path.
- CloudFront's default root object applies only to `/`. A directory such as `/schemas/` needs a small function that appends `index.html`. Your footer links `schemas/index.html` explicitly, so it works as is.
- The ACM certificate must be in `us-east-1` and cover `yo-ai.ai` and `www.yo-ai.ai`.

## Moving DNS and the registration

1. Create the hosted zone and copy every record first: the Google MX, SPF, DKIM (`google._domainkey`), DMARC, and verification TXT records. TXT values over 255 characters, such as 2048-bit DKIM keys, must be split into quoted strings.
2. Check whether DNSSEC is on at Network Solutions. If it is, remove the DS record before changing nameservers.
3. Lower TTLs a day or two ahead.
4. Switch the nameservers, confirm the site and mail still work, then transfer the registration. Check the expiry date first: for some geographic TLDs a transfer does not extend the term.

## Test the mail path before the apex MX moves

Delegate `inbound-test.yo-ai.ai` to its own Route 53 zone by adding NS records at Network Solutions. That works before the full migration. Then use `gate/fork_test_mailmanager.py`. You can also send straight to the endpoint's A-record hostname on port 25 with no DNS at all.

## DKIM on everything you send

- **SES:** Easy DKIM, set up by `phase1_ses_identity.py`, signs mail whose `From` is a verified `yo-ai.ai` address.
- **Google Workspace:** turn on its own DKIM key in the Admin console and publish the `google._domainkey` TXT record. The two selectors coexist.
- **DMARC:** publish `p=none` with a report address first, to find senders that are not signed, then tighten it.
