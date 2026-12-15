# Catalog format and ingestion

This directory is intentionally a **format/requirements** document, not a
fabricated domain list. A catalog is data, not code: it needs a source,
version, license/terms, and a stable format before it can be used for policy.

Suggested TSV (header required):

```
domain<TAB>action<TAB>note
```

Rules for ingestion:

- `domain` must be an IDNA/A-label domain; `*.example.com` wildcards are
  supported by the policy engine (glob/path.Match semantics).
- `action` is `allow`, `block`, `exit`, or `l4` (L4 needs a separate exit/port
  definition in the panel; catalogs do not carry secrets or credentials).
- Keep a `source`, `version`, `license`, and `updated_at` metadata file next to
  the data. Do not publish someone else's list without permission.
- The 171+ Swiss list mentioned in the project goals is **not included here**.
  Add it only when the source/license/version is known; then convert it to the
  TSV above and import it as groups (or generate rules) through a reviewed
  tool. The policy engine already accepts domain/wildcard/regex/geosite-style
  patterns.
