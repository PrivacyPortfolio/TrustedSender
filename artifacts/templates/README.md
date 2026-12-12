# artifacts/templates

These artifacts are email send templates with placeholders from the data-dictionary that correspond with forms and personalized landing pages.

| Folder | What it is |
|---|---|
Every file here has a manifest in `code/data-dictionary/manifests/`, and `python code/data-dictionary/dictlint.py` checks that its placeholders and tags exist in the dictionary.

Rules for templates and pages: placeholders must be dictionary keys; `x-` tags must be registered in the dictionary's `metaTags`.

