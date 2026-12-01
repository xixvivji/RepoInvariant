# Node.js version contracts

Set `versions.node.expected` to a quoted major, such as `"22"`. Configure repository-relative
patterns to constrain the scan, especially when multiple applications use different majors.
`--no-versions` disables both Node.js and Java checks. Set up the Node.js contract explicitly in
YAML. The baseline scope digest changes when the Node.js contract is enabled.

| Source name | Recognized declarations |
|---|---|
| `version_files` | One value in a configured file, typically `.nvmrc` or `.node-version`, with blank and full-line comment lines ignored |
| `dockerfiles` | Literal official Docker Hub `node` image names in `FROM` instructions, including numeric tags with a distribution suffix, such as `22-alpine`; literal global `ARG` defaults are supported |
| `workflows` | `node-version` in an `actions/setup-node` step, or a literal repository-relative `node-version-file` referring to `.nvmrc` or `.node-version` |

Numeric selectors such as `22`, `v22.14.0`, `22.x`, and `22.14.x` are reduced to a major.
An explicit nonempty `node-version` takes precedence over `node-version-file`. When a workflow
reads a file also matched by `version_files`, the report shows its location once. Other
workflow file formats, dependency engines, custom Docker images, and arbitrary selectors are
outside the comparable syntax. See [setup-node](https://github.com/actions/setup-node) for the
complete set of selectors that GitHub Actions can evaluate.

## VER001

The recognized major differs from the configured major. The default severity is `error`.
The identity includes the runtime, source group, relative file, and observed major.

## VER002

The declaration cannot be reduced to a literal major, for example a matrix expression, an
alias like `lts/*`, a range like `>=22`, or the Docker tag `latest`. The default severity is
`warning`. The identity includes the runtime, source group, and relative file. The selector text
is omitted from the finding.

## VER003

A source named in `versions.node.required` contains no recognized declaration. The default
severity is `warning`. A recognized unresolved declaration has coverage and is handled by
VER002. `doctor --strict` fails when a required group is missing, including when VER003 is
disabled. The identity includes the runtime and source group.
