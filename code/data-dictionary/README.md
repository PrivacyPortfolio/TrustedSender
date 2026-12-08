# data-dictionary

`dictionary.source.json` is the single source of truth. `python dictlint.py` checks it, generates the placeholder keys (`generated-keys.json`, via `--emit`) and checks every manifest, template, form and page against it. It must report 0 errors.

## Sections of `dictionary.source.json`

| Section | What it defines |
|---|---|
| `placeholderEntities`, `roles` | The `{{...}}` placeholder keys (capped by `budget`: 95 of 96 used) |
| `identifier`, `relationship` | A Party's channel handles (email, phone, ...) and the links between Parties |
| `idKinds`, `idAliases`, `aliasProvenance` | Every object ID: format, minting module, visibility, composites; external values mapped to IDs; how an alias was bound |
| `events`, `logEnvelope`, `eventAuthorization` | Event types and their evidence; the log entry shape; who may log each event |
| `actions`, `outcomes`, `domainEvents`, `campaign` | What can be done and how it ends; the crosswalk from your earlier event names |
| `registration`, `representation` | The TrustedSender Program enrolment (statuses, admission policy) and who acts for an Entity (draft roles) |
| `metaTags` | The `x-` meta tag registry, by profile (message, interaction-page, page) |
| `scopes`, `controlTerms`, `controls` | The layers a control attaches to, its vocabulary, and the 16 controls |
| `principles`, `changelog` | The rules in prose, and what changed |

`manifests/` has one file per artifact. It names the artifact's files and the dictionary version it needs, and may declare a `tagProfile`. `docs/` holds the original placeholder reference.
