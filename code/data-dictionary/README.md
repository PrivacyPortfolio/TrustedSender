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

`manifests/` has one file per artifact. It names the artifact's files and the dictionary version it needs, and may declare a `tagProfile`.

## Sets (pilot)

A set records which file versions belong together: `sets/<set>@<version>.manifest.json`. Each file keeps its
own version. `python setcheck.py` checks the sets; `python setcheck.py --help` lists the other commands.

1. Edit the files, then `python setcheck.py hash <set>@<version>`.
2. `python setcheck.py release <set>@<version>`, commit, and create the tag it prints. Push the tag
   (`git push origin set/<set>@<version>`). Never move or delete it: it is what `restore` reads.
3. To change anything afterwards, copy the manifest to a new set version and bump the changed file's version.

A restored set is the source that was released. It is not proof of what one person received; see `BACKLOG.md`.

## Changing the dictionary with a patch

1. `python dictpatch.py <name>.patch.json` shows what would be added or replaced. Read any `REMOVES` line.
2. `python dictpatch.py <name>.patch.json --apply` merges it under a new version number, if nothing that works now would break.
3. Review `git diff`, then commit the dictionary and the applied patch together.

Keep one pending patch at a time. A patch written before another was merged can undo part of it.
