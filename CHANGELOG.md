# Changelog

## [Unreleased]

MINOR: `libsigma-sigmac` exits 3 when a rule is not compiled. No `.sigmac`
or `rules.corr.json` change for a batch whose rules all compile.

- A rule pySigma refuses while parsing (a regexp its RE2 check rejects, an
  unknown modifier) is now recorded in `errors` with its title and uuid and
  skipped, like a rule outside the supported subset. Before, the exception
  ended `compile_rules` and `libsigma-sigmac` for the whole batch, and
  `compile_directory` dropped every rule of that file.
- `libsigma-sigmac` lists each rule it could not compile with its title and
  uuid, still writes its files, and exits 3 when there is at least one.
  `--allow-errors` exits 0 instead. A dropped rule is not an error.

## [0.4.1]

PATCH: a compile fix. The `.sigmac` changes only for a rule whose value
escapes a wildcard.

- An escaped `\*` or `\?` in a string value is now the character itself.
  The backend rebuilt values from their plain form, which shows an escaped
  wildcard as a backslash followed by a wildcard, so `'/tn \*'` compiled to
  a regexp for a backslash followed by anything. Such a rule missed the
  events it describes, and a `\?` value also matched a backslash followed
  by any character.

## [0.4.0]

MINOR: one new output file. No `.sigmac` or `rules.corr.json` change.

- `libsigma-sigmac --meta PATH` writes `rules.meta.json`:
  `{"version": 1, "rules": {"<rule id>": {uuid, title, level, mitre,
  mitre_all, status, verdict}}}`, keyed by the rule id the `.sigmac`
  carries and mmsigma writes as `sigma.rules[].id`. `CompileResult`
  exposes the same text as `meta_artifact`, and `sidecar_to_json`
  serialises a sidecar.

## [0.3.0]

MINOR: one optional `rules.corr.json` key. No `.sigmac` change.

- A top-level `group-by-ignore-case` on a correlation (a group-by field,
  a list of them, or `true`) emits `group_by_fold`, parallel to
  `group_by`, with `"ascii"` for the listed fields and `"exact"` for the
  others. libsigma then keys those fields without regard to ASCII case.
  A name that is not in `group-by` drops the correlation with a reason.
  Without the key nothing changes in the artifact. `group_by_fold` needs
  libsigma 5.0.0.

## [0.2.1]

PATCH: license change only. No `.sigmac` or `rules.corr.json` change,
no change in what the backend compiles.

- The package is now Apache-2.0, the same as libsigma. It was
  LGPL-2.1-only. pySigma stays an LGPL-2.1 dependency that this
  package imports and does not ship. See NOTICE.

## [0.2.0]

MINOR: two `libsigma-sigmac` options. No `.sigmac` or `rules.corr.json`
change.

- `--fields FILE` drops a rule that reads a field the file does not
  list, and limits correlation group-by fields to the list. A line
  `prefix.*` accepts every field under that prefix.
- `--placeholders FILE` reads `|expand` values from a YAML or JSON
  mapping.

## [0.1.1]

PATCH: two value types no longer drop the rule. No `.sigmac` or
`rules.corr.json` change.

- A boolean value (`Signed: true`) compiles to a case-insensitive
  equality on `true` or `false`. It used to drop the rule with
  "unsupported value type SigmaBool".
- A fieldless `|re` keyword compiles to a regex over `event.original`,
  case-sensitive unless `|i`. It used to drop the rule.

## [0.1.0]

- First public backend. Sigma YAML to a libsigma `.sigmac` v5 artifact
  and `rules.corr.json` version 1.
- Optional ECS rename for taxonomy `sigma`. Taxonomy `ecs` and
  `--no-ecs` compile field names as written.
- The rename tables are also the pySigma pipeline `libsigma_ecs`.
- No deployment field allowlist. Callers drop rules they cannot match.
- Supports pySigma 1.3 and later 1.x, and 2.x. CI runs both lines.
