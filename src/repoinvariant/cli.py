"""Command-line interface for local use and CI merge gates."""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from repoinvariant import __version__
from repoinvariant.baseline import (
    BaselineError,
    apply_baseline,
    create_baseline,
    load_baseline,
    render_baseline,
)
from repoinvariant.config import CONFIG_NAME, DEFAULT_CONFIG_TEXT, ConfigError, load_config
from repoinvariant.detection import detect_config, render_detected_config
from repoinvariant.doctor import (
    build_doctor_report,
    render_doctor_report,
    strict_doctor_issues,
)
from repoinvariant.env_contracts import scan_env_contracts
from repoinvariant.filesystem import atomic_write_text
from repoinvariant.github_actions import emit_github_feedback
from repoinvariant.models import BaselineStatus, ScanResult, Severity
from repoinvariant.plugin_api import (
    LoadedPlugin,
    load_plugins,
    plugin_scope_payload,
    scan_plugins,
)
from repoinvariant.reporters import render, safe_console_text
from repoinvariant.traceability import scan_traceability
from repoinvariant.version_contracts import scan_version_contracts

BASELINE_NAME = ".repoinvariant-baseline.json"


def _print_error(error: object) -> None:
    print(f"repoinvariant: {safe_console_text(str(error))}", file=sys.stderr)


def _add_baseline_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("path", nargs="?", default=".", type=Path, help="repository root")
    parser.add_argument("--config", type=Path, help=f"config path (default: {CONFIG_NAME})")
    parser.add_argument("--no-env", action="store_true", help="skip environment contracts")
    parser.add_argument("--no-features", action="store_true", help="skip feature traceability")
    parser.add_argument("--no-versions", action="store_true", help="skip version contracts")
    parser.add_argument(
        "--plugin",
        action="append",
        default=[],
        metavar="ID",
        help="include an installed repoinvariant.scanners.v1 plugin (repeatable)",
    )


def _baseline_prune_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoinvariant baseline prune",
        description="Preview or remove resolved entries from an existing adoption baseline.",
    )
    _add_baseline_scan_arguments(parser)
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path(BASELINE_NAME),
        help=f"baseline to prune (default: {BASELINE_NAME})",
    )
    parser.add_argument("--write", action="store_true", help="apply the previewed removals")
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoinvariant",
        description="Catch contract drift across repository artifacts before merge.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    check = subcommands.add_parser("check", help="scan a repository and fail on contract drift")
    check.add_argument("path", nargs="?", default=".", type=Path, help="repository root")
    check.add_argument("--config", type=Path, help=f"config path (default: {CONFIG_NAME})")
    check.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        dest="format_name",
    )
    check.add_argument("--output", type=Path, help="write the report to a file")
    check.add_argument(
        "--fail-on",
        choices=("error", "warning"),
        default="error",
        help="minimum finding severity that returns exit code 1",
    )
    check.add_argument("--no-env", action="store_true", help="skip environment contracts")
    check.add_argument("--no-features", action="store_true", help="skip feature traceability")
    check.add_argument("--no-versions", action="store_true", help="skip version contracts")
    check.add_argument(
        "--plugin",
        action="append",
        default=[],
        metavar="ID",
        help="run an installed repoinvariant.scanners.v1 plugin (repeatable)",
    )
    check.add_argument(
        "--baseline",
        type=Path,
        help="suppress findings accepted in a repository baseline",
    )
    check.add_argument(
        "--fail-on-stale-baseline",
        action="store_true",
        help="fail if the selected baseline has resolved entries to prune",
    )
    check.add_argument("--github-actions", action="store_true", help=argparse.SUPPRESS)

    baseline = subcommands.add_parser(
        "baseline",
        help="snapshot findings or preview resolved entries with 'baseline prune'",
        epilog="Run 'repoinvariant baseline prune --help' for baseline maintenance.",
    )
    _add_baseline_scan_arguments(baseline)
    baseline.add_argument(
        "--output",
        type=Path,
        default=Path(BASELINE_NAME),
        help=f"baseline output path (default: {BASELINE_NAME})",
    )
    baseline.add_argument("--force", action="store_true", help="replace an existing baseline")

    doctor = subcommands.add_parser(
        "doctor",
        help="explain configured scan ranges, targets, exclusions, and inactive rules",
    )
    doctor.add_argument("path", nargs="?", default=".", type=Path, help="repository root")
    doctor.add_argument("--config", type=Path, help=f"config path (default: {CONFIG_NAME})")
    doctor.add_argument(
        "--baseline",
        type=Path,
        help="check whether an adoption baseline matches the effective scan scope",
    )
    doctor.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="format_name",
    )
    doctor.add_argument(
        "--verbose",
        action="store_true",
        help="list bounded, repository-relative patterns and paths",
    )
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="fail when an effective scanner is empty or a required range is missing",
    )
    doctor.add_argument("--no-env", action="store_true", help="skip environment contracts")
    doctor.add_argument("--no-features", action="store_true", help="skip feature traceability")
    doctor.add_argument("--no-versions", action="store_true", help="skip version contracts")
    doctor.add_argument(
        "--plugin",
        action="append",
        default=[],
        metavar="ID",
        help="include an installed plugin when checking baseline scope (repeatable)",
    )

    init = subcommands.add_parser("init", help=f"create a starter {CONFIG_NAME}")
    init.add_argument("path", nargs="?", default=".", type=Path, help="repository root")
    init.add_argument("--force", action="store_true", help="replace an existing config")
    init.add_argument(
        "--detect",
        action="store_true",
        help="include only supported artifact ranges already present in the repository",
    )
    return parser


def _resolve_root(path: Path, *, create: bool = False) -> Path:
    try:
        root = path.expanduser().resolve()
        if create:
            root.mkdir(parents=True, exist_ok=True)
        elif not root.is_dir():
            raise ValueError(f"repository root does not exist: {root}")
    except (OSError, RuntimeError) as exc:
        action = "create" if create else "resolve"
        raise ValueError(f"cannot {action} repository root: {exc}") from exc
    return root


def _candidate_path(root: Path, path: Path) -> Path:
    candidate = path if path.is_absolute() else root / path
    return Path(os.path.abspath(candidate))


def _same_path(root: Path, left: Path, right: Path) -> bool:
    left_candidate = _candidate_path(root, left)
    right_candidate = _candidate_path(root, right)
    if left_candidate == right_candidate or str(left_candidate).casefold() == str(
        right_candidate
    ).casefold():
        return True
    try:
        return os.path.samefile(left_candidate, right_candidate)
    except OSError:
        return False


def _scan(
    root: Path,
    config: dict[str, object],
    *,
    no_env: bool,
    no_features: bool,
    no_versions: bool,
    plugins: Sequence[LoadedPlugin] = (),
) -> ScanResult:
    result = ScanResult()
    if not no_env:
        result.extend(scan_env_contracts(root, config))
    if not no_features:
        result.extend(scan_traceability(root, config))
    if not no_versions:
        result.extend(scan_version_contracts(root, config))
    if plugins:
        result.extend(scan_plugins(root, plugins))
    return result


def _check(args: argparse.Namespace) -> int:
    try:
        if args.fail_on_stale_baseline and args.baseline is None:
            raise ValueError("--fail-on-stale-baseline requires --baseline")
        root = _resolve_root(args.path)
        if args.baseline and args.output and _same_path(root, args.baseline, args.output):
            raise ValueError("baseline file and report output must be different paths")
        config_path = args.config or Path(CONFIG_NAME)
        if args.baseline and _same_path(root, args.baseline, config_path):
            raise ValueError("baseline file and configuration file must be different paths")
        config = load_config(root, args.config)
        plugins = load_plugins(args.plugin, config, repository_root=root)
        plugin_scope = plugin_scope_payload(plugins)
        result = _scan(
            root,
            config,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugins=plugins,
        )
        if args.baseline:
            application = apply_baseline(
                result,
                load_baseline(root, args.baseline),
                config,
                no_env=args.no_env,
                no_features=args.no_features,
                no_versions=args.no_versions,
                plugin_scope=plugin_scope,
            )
            result = application.result
            result.baseline = BaselineStatus(
                suppressed_count=application.suppressed_count,
                stale_count=application.stale_count,
                fail_on_stale=args.fail_on_stale_baseline,
            )
            if not args.github_actions:
                print(
                    "RepoInvariant baseline: "
                    f"{application.suppressed_count} suppressed, "
                    f"{application.stale_count} stale.",
                    file=sys.stderr,
                )
                if application.stale_count:
                    print(
                        "Run 'repoinvariant baseline prune' with the same scan options "
                        "to review resolved entries.",
                        file=sys.stderr,
                    )
    except (BaselineError, ConfigError, OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2

    fail_on = Severity(args.fail_on)
    report = render(result, root, args.format_name, fail_on)
    output: Path | None = None
    try:
        if args.output:
            output = atomic_write_text(root, args.output, report, label="report output")
            print(
                f"RepoInvariant report written to {safe_console_text(str(output))}",
                file=sys.stderr,
            )
        else:
            destination = sys.stderr if args.github_actions else sys.stdout
            print(report, end="", file=destination)
        if args.github_actions:
            if result.baseline is not None:
                print(
                    "::notice title=RepoInvariant baseline::"
                    f"{result.baseline.suppressed_count} suppressed, "
                    f"{result.baseline.stale_count} stale."
                )
                if result.baseline.blocks:
                    print(
                        "::error title=RepoInvariant baseline::"
                        "The baseline has resolved entries. Run repoinvariant baseline prune "
                        "with the same scan options and review the removals."
                    )
            emit_github_feedback(result, root, fail_on, output)
    except (OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2

    return 1 if result.blocks(fail_on) else 0


def _baseline(args: argparse.Namespace) -> int:
    try:
        root = _resolve_root(args.path)
        config_path = args.config or Path(CONFIG_NAME)
        if _same_path(root, args.output, config_path):
            raise ValueError("baseline output and configuration file must be different paths")
        destination = _candidate_path(root, args.output)
        if (destination.exists() or destination.is_symlink()) and not args.force:
            raise ValueError(
                f"{destination} already exists (use --force to replace it after review)"
            )
        config = load_config(root, args.config)
        plugins = load_plugins(args.plugin, config, repository_root=root)
        plugin_scope = plugin_scope_payload(plugins)
        result = _scan(
            root,
            config,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugins=plugins,
        )
        baseline = create_baseline(
            result,
            config,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugin_scope=plugin_scope,
        )
        output = atomic_write_text(
            root,
            args.output,
            render_baseline(baseline),
            label="baseline output",
            overwrite=args.force,
        )
    except (BaselineError, ConfigError, OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2
    print(
        f"Created {safe_console_text(str(output))} with "
        f"{len(baseline.findings)} accepted finding(s)."
    )
    print(
        "Warning: this baseline suppresses matching findings. Generate or update it only "
        "from a trusted base branch, and review every baseline change.",
        file=sys.stderr,
    )
    return 0


def _baseline_prune(args: argparse.Namespace) -> int:
    try:
        root = _resolve_root(args.path)
        if _same_path(root, args.baseline, args.config or Path(CONFIG_NAME)):
            raise ValueError("baseline file and configuration file must be different paths")
        baseline = load_baseline(root, args.baseline)
        config = load_config(root, args.config)
        plugins = load_plugins(args.plugin, config, repository_root=root)
        result = _scan(
            root,
            config,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugins=plugins,
        )
        application = apply_baseline(
            result,
            baseline,
            config,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugin_scope=plugin_scope_payload(plugins),
        )
        if not application.stale_count:
            print("No stale baseline entries.")
            return 0

        if args.write:
            if load_baseline(root, args.baseline) != baseline:
                raise BaselineError("baseline changed during the scan; rerun baseline prune")
            updated = replace(baseline, findings=application.retained_findings)
            atomic_write_text(root, args.baseline, render_baseline(updated), label="baseline file")
    except (ConfigError, OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2

    action = "Removed" if args.write else "Would remove"
    entries = "entry" if application.stale_count == 1 else "entries"
    print(f"{action} {application.stale_count} stale baseline {entries}.")
    retained = set(application.retained_findings)
    counts = Counter(
        (entry.code, entry.severity.value) for entry in baseline.findings if entry not in retained
    )
    for (code, severity), count in sorted(counts.items()):
        print(f"  {code} ({severity}): {count}")
    return 0


def _doctor(args: argparse.Namespace) -> int:
    try:
        root = _resolve_root(args.path)
        config = load_config(root, args.config)
        plugins = load_plugins(args.plugin, config, repository_root=root)
        report = build_doctor_report(
            root,
            config,
            config_path=args.config,
            baseline_path=args.baseline,
            no_env=args.no_env,
            no_features=args.no_features,
            no_versions=args.no_versions,
            plugin_scope=plugin_scope_payload(plugins),
            verbose=args.verbose,
        )
        rendered = render_doctor_report(report, args.format_name)
        print(rendered, end="")
    except BaselineError:
        _print_error("selected baseline is invalid or unsafe")
        return 2
    except (ConfigError, OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2
    if not args.strict:
        return 0
    issues = strict_doctor_issues(report)
    for issue in issues:
        _print_error(f"doctor --strict: {issue}")
    return 1 if issues else 0


def _init(args: argparse.Namespace) -> int:
    try:
        root = _resolve_root(args.path, create=True)
    except ValueError as exc:
        _print_error(exc)
        return 2
    destination = root / CONFIG_NAME
    if (destination.exists() or destination.is_symlink()) and not args.force:
        print(
            "repoinvariant: "
            f"{safe_console_text(str(destination))} already exists "
            "(use --force to replace it)",
            file=sys.stderr,
        )
        return 2
    try:
        config_text = (
            render_detected_config(detect_config(root))
            if args.detect
            else DEFAULT_CONFIG_TEXT
        )
        atomic_write_text(root, destination, config_text, label="configuration file")
    except (ConfigError, OSError, UnicodeError, ValueError) as exc:
        _print_error(exc)
        return 2
    print(f"Created {safe_console_text(str(destination))}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:2] == ["baseline", "prune"]:
        return _baseline_prune(_baseline_prune_parser().parse_args(arguments[2:]))
    args = build_parser().parse_args(arguments)
    if args.command == "check":
        return _check(args)
    if args.command == "baseline":
        return _baseline(args)
    if args.command == "doctor":
        return _doctor(args)
    if args.command == "init":
        return _init(args)
    raise AssertionError(f"unhandled command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
