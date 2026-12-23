"""The factor list of TrustedSender_Decision-Factors_Template_v2.html: id, group, answer kind, best label, question.

kind is what an analysis may answer: bool | int | str | list (of short strings).
A bool answers the question as asked: True means yes.
"""
GROUPS = ("Who sent it", "What it does", "How the sender behaves", "Their infrastructure")
_TABLE = """
auth-spf|0|bool|Validated|Did SPF pass, and does it align with From?
auth-dkim|0|bool|Validated|Did DKIM pass, and does it align with From?
auth-dmarc|0|str|Observed|What was the DMARC result? (pass, fail or none)
id-reply|0|bool|Validated|Does Reply-To differ from From?
id-imitate|0|bool|Inferred|Does the name or domain imitate someone else?
id-platform|0|list|Inferred|Which platform or vendors handled it?
con-type|1|str|Inferred|Marketing, transactional, PHI/SPI or a mix?
con-ask|1|str|Observed|What does it ask me to do?
con-links|1|bool|Validated|Do links go where they appear to go?
con-files|1|bool|Validated|Are there attachments or scripts?
trk-open|1|bool|Validated|Does it track opens?
trk-click|1|bool|Inferred|Are links unique to me?
opt-out|1|bool|Validated|Is there one-click unsubscribe?
beh-freq|2|int|Validated|How often do they write? (messages in the history)
beh-after|2|bool|Inferred|Did anything change after I engaged or opted out?
beh-reply|2|bool|Observed|Do they answer my privacy requests?
beh-honor|2|bool|Inferred|Do they honor LIMIT, KNOW, OPT OUT and DELETE?
data-share|2|bool|Inferred|Do they share or enrich my data?
data-merge|2|bool|Inferred|Do they mix health data with marketing?
inf-tls|3|str|Observed|Was delivery encrypted, and with what TLS version? (for example TLSv1.3, or none)
inf-policy|3|bool|Validated|Do they publish MTA-STS or DNSSEC?
inf-rep|3|bool|Validated|Do reputation services flag them?
inf-domain|3|str|Validated|How old is the domain, and who registered it?
"""
FACTORS = {}
for _line in _TABLE.strip().splitlines():
    _id, _g, _kind, _best, _q = _line.split("|")
    FACTORS[_id] = {"group": GROUPS[int(_g)], "kind": _kind, "best": _best, "question": _q}
