# artifacts

What people and agents see. Nothing here runs, apart from one build helper in `forms/`.

| Folder | What it is |
|---|---|
| `forms/` | Schema-driven forms: a JSON Schema plus a UI file per form. `bundle_schema.py` builds each standalone `*.schema.json` from its `*.src.schema.json` and `common.defs.schema.json`. `code/FormRenderer` turns them into HTML, PDF and more. |
| `landing_pages/yo-ai.ai/` | Pages and page fragments for yo-ai.ai. |
| `templates/` | Email and page templates. Each uses dictionary placeholders such as `{{CP_org_name}}` and `x-` meta tags. |

Every file here has a manifest in `code/data-dictionary/manifests/`, and `python code/data-dictionary/dictlint.py` checks that its placeholders and tags exist in the dictionary.

Rules for templates and pages: placeholders must be dictionary keys; `x-` tags must be registered in the dictionary's `metaTags`; no `Message-ID` meta tag; no private IDs.

