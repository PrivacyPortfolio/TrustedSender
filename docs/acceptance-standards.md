# Acceptance standards

Ten checks TrustedSender must pass, taken from the questions a buyer asks an email-security product. Each is a pass or fail
statement with a test. Status is the state of the repository at the last review; change it when a test lands.
Last reviewed: 2026-12-18. Items in `BACKLOG.md` carry the work.

**Signature-preserving** (used below). The delivered message equals the stored original in every header its DKIM signature
covers and in the body, byte for byte. Allowed: trace headers added above the original (Received, Authentication-Results, ARC)
and headers TrustedSender adds that no signature covers. Not allowed: any body change, any change to a signed header, a new
MIME wrapper, a rewritten link, a stripped attachment.

| # | Standard | Test | Status |
|---|---|---|---|
| S1 | Delivered mail is signature-preserving. | The canary test in `config/implementation_guides/aws/gate/README.md`: `compare_eml.py` on the stored and delivered copies, and `dkim=pass` at the receiving provider. Repeat after the gate adds a header. | `compare_eml.py` is built and tested. The canary test has not run. The gate adds no headers yet. |
| S2 | Every message accepted past the traffic policy reaches exactly one end state: delivered, held or blocked, never lost or delivered unclassified. | Send duplicates and a poison message, stop the intake and start it again. The S3 objects, the `EmailReceived` events and the `MessageClassified` events must agree. | The intake returns the first event for a redelivered notification and logs a missing object. The classify step logs nothing for a message it cannot read or whose hash no longer matches, so that message stays undecided. Nothing compares the counts or alarms on the oldest undecided message (70). |
| S3 | Original identifiers are kept, so a message can be joined to its delivered copy. | Each `EmailReceived` holds the S3 pointer and SHA-256. The original Message-ID is visible at the receiving provider. | The intake records the pointer and hash. The join to the delivered copy is untested. |
| S4 | A decision can be explained from what was logged. | `MessageClassified` carries the reason code and the hash of the lists used, and the lists can be read by that hash. | `classify_step.py` logs the reason code and `rulesSha256` (the list entries plus the own domains), and its tests check that the stored rules hash to the value logged, that no event is logged when they could not be stored, and that changed rules give a new event. Nothing calls the step, and no real archive stores the rules by hash (33, 71). |
| S5 | Sender identity is the authenticated identity, never the display name. | Display-name, look-alike-domain and unaligned-signature cases. | Built: `code/EmailAnalysis/tests/test_trust_classifier*.py`. Intermediary, forwarded and own-domain agent mail are open (67, 68, 69). |
| S6 | Either no AI or ML reads message content, or every read is logged. | No inference runs in the classifier. An agent read that bypasses the log must fail. | No ML today. The agent read path is not built (72). |
| S7 | Hitting a limit holds the message and says so; it is never "clean". | Oversize, truncated and many-signature messages. | The intake flags truncated headers and oversize objects. The classifier holds on a signature or parse limit without a reason of its own (71). |
| S8 | A stage that fails never delivers unclassified mail. | Stop the intake or the classifier: mail stays stored, nothing is delivered, an alarm fires. | The fork test's rule continues past a failed S3 or SNS action, so delivery never waits on it. The gate has no notification yet, and the queue, dead-letter queue and alarms are not built (45, 70). |
| S9 | Every list entry carries a reason, an author and an expiry. | An entry without a reason or author is refused; an expired entry is ignored. | Built and tested for the classifier's lists. The `addresses` policy has neither reason nor expiry (19). |
| S10 | An outbound message can be joined to its bounce. | A tagged return path, then a bounce that matches the send. | Not applicable until an outbound path exists. |

## Decisions that shape S5

**Mail sent through a service on someone's behalf.** The classifier allows only on a DKIM signature aligned with the From
domain, and a service usually signs with its own domain. The intended answer: `sender_org_inference.py` names the organization
an intermediary sends for, the intermediary's sending address is added to that organization's registration, and the registered
contact is told by a TrustedSenderPreferences change event. Only the inference helper exists, and it reads an exported CSV
(item 67).

**Own-domain mail.** An owned domain's mail is allowed when it is signed and aligned, so a compromised mailbox or an agent
sending as a user passes. A provenance header is required instead of a separate address per agent (68).

**Forwarded mail.** A message forwarded by an allowed sender is judged as the forwarder's message, whatever it contains, and
SPF, ARC and SRS are not evaluated. Releasing a held message by forwarding it works but is not a logged decision (69).
