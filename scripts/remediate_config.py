# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
"""Superset configuration error detection and auto-remediation script.

Scans a superset_config.py file for common misconfigurations, reports
each issue found, and applies fixes automatically.

Usage:
    python scripts/remediate_config.py [path/to/superset_config.py]

If no path is provided, defaults to docker/pythonpath_dev/superset_config.py.
"""

from __future__ import annotations

import argparse
import re
import secrets
import sys
from pathlib import Path

VALID_CACHE_TYPES = frozenset(
    {
        "NullCache",
        "SimpleCache",
        "FileSystemCache",
        "RedisCache",
        "RedisSentinelCache",
        "RedisClusterCache",
        "UWSGICache",
        "MemcachedCache",
        "SASLMemcachedCache",
        "SpreadSASLMemcachedCache",
    }
)

KNOWN_FEATURE_FLAGS = frozenset(
    {
        "AG_GRID_TABLE_ENABLED",
        "ALERT_REPORT_TABS",
        "ALERT_REPORTS",
        "ALERT_REPORTS_FILTER",
        "ALERT_REPORT_WEBHOOK",
        "ALERTS_ATTACH_REPORTS",
        "ALLOW_ADHOC_SUBQUERY",
        "ALLOW_FULL_CSV_EXPORT",
        "AVOID_COLORS_COLLISION",
        "AWS_DATABASE_IAM_AUTH",
        "CACHE_IMPERSONATION",
        "CACHE_QUERY_BY_USER",
        "CHART_PLUGINS_EXPERIMENTAL",
        "CSS_TEMPLATES",
        "CSV_UPLOAD_PYARROW_ENGINE",
        "DASHBOARD_RBAC",
        "DASHBOARD_VIRTUALIZATION",
        "DASHBOARD_VIRTUALIZATION_DEFER_DATA",
        "DATAPANEL_CLOSED_BY_DEFAULT",
        "DATASET_FOLDERS",
        "DATE_FORMAT_IN_EMAIL_SUBJECT",
        "DATE_RANGE_TIMESHIFTS_ENABLED",
        "DISABLE_EMBEDDED_SUPERSET_LOGOUT",
        "DRILL_BY",
        "DRILL_TO_DETAIL",
        "DRUID_JOINS",
        "DYNAMIC_PLUGINS",
        "EMBEDDABLE_CHARTS",
        "EMBEDDED_SUPERSET",
        "ENABLE_ADVANCED_DATA_TYPES",
        "ENABLE_DASHBOARD_DOWNLOAD_WEBDRIVER_SCREENSHOT",
        "ENABLE_DASHBOARD_SCREENSHOT_ENDPOINTS",
        "ENABLE_EXTENSIONS",
        "ENABLE_FACTORY_RESET_COMMAND",
        "ENABLE_JAVASCRIPT_CONTROLS",
        "ENABLE_SUPERSET_META_DB",
        "ENABLE_TEMPLATE_PROCESSING",
        "ESCAPE_MARKDOWN_HTML",
        "ESTIMATE_QUERY_COST",
        "FAB_API_KEY_ENABLED",
        "FILTERBAR_CLOSED_BY_DEFAULT",
        "FORCE_GARBAGE_COLLECTION_AFTER_EVERY_REQUEST",
        "GLOBAL_ASYNC_QUERIES",
        "GLOBAL_TASK_FRAMEWORK",
        "GRANULAR_EXPORT_CONTROLS",
        "IMPERSONATE_WITH_EMAIL_PREFIX",
        "LISTVIEWS_DEFAULT_CARD_VIEW",
        "MATRIXIFY",
        "MENU_HIDE_USER_INFO",
        "OPTIMIZE_SQL",
        "PLAYWRIGHT_REPORTS_AND_THUMBNAILS",
        "PRESTO_EXPAND_DATA",
        "RLS_IN_SQLLAB",
        "SLACK_ENABLE_AVATARS",
        "SQLLAB_BACKEND_PERSISTENCE",
        "SQLLAB_FORCE_RUN_ASYNC",
        "SSH_TUNNELING",
        "TAGGING_SYSTEM",
        "THUMBNAILS",
        "USE_ANALOGOUS_COLORS",
    }
)

INSECURE_SECRET_KEYS = frozenset(
    {
        "CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET",
        "thisismysecretkey",
        "changeme",
        "secret",
        "supersecret",
        "your_secret_key_here",
        "\\x02\\x01thisismyscretkey\\x01\\x02\\\\e\\\\y\\\\y\\\\h",
    }
)

MIN_SECRET_KEY_LENGTH = 32


class ConfigIssue:
    """Represents a detected configuration problem."""

    def __init__(
        self,
        severity: str,
        description: str,
        line_number: int | None = None,
        fix_description: str | None = None,
    ) -> None:
        self.severity = severity
        self.description = description
        self.line_number = line_number
        self.fix_description = fix_description

    def __str__(self) -> str:
        loc = f" (line {self.line_number})" if self.line_number else ""
        fix = f"\n    FIX: {self.fix_description}" if self.fix_description else ""
        return f"  [{self.severity}]{loc} {self.description}{fix}"


def _find_line(content: str, substring: str) -> int | None:
    """Return the 1-based line number of the first occurrence of *substring*."""
    idx = content.find(substring)
    if idx == -1:
        return None
    return content[:idx].count("\n") + 1


def check_secret_key(content: str) -> tuple[list[ConfigIssue], str]:
    """Detect insecure SECRET_KEY values and fix them."""
    issues: list[ConfigIssue] = []
    fixed = content

    pattern = re.compile(
        r'^(\s*SECRET_KEY\s*=\s*)["\']([^"\']*)["\']',
        re.MULTILINE,
    )
    if match := pattern.search(content):
        key_value = match.group(2)
        line_num = _find_line(content, match.group(0))

        if key_value in INSECURE_SECRET_KEYS or len(key_value) < MIN_SECRET_KEY_LENGTH:
            new_key = secrets.token_urlsafe(42)
            replacement = (
                f'{match.group(1)}os.environ.get("SUPERSET_SECRET_KEY", "{new_key}")'
            )
            issues.append(
                ConfigIssue(
                    severity="CRITICAL",
                    description=(
                        f"Insecure SECRET_KEY detected: '{key_value}'. "
                        "A weak or default secret key compromises session security."
                    ),
                    line_number=line_num,
                    fix_description=(
                        "Replaced with env-var lookup and generated secure fallback."
                    ),
                )
            )
            fixed = fixed[: match.start()] + replacement + fixed[match.end() :]
    return issues, fixed


def check_cache_type(content: str) -> tuple[list[ConfigIssue], str]:
    """Detect invalid CACHE_TYPE values and fix typos."""
    issues: list[ConfigIssue] = []
    fixed = content

    pattern = re.compile(r'"CACHE_TYPE"\s*:\s*"([^"]+)"')
    for match in pattern.finditer(content):
        cache_type = match.group(1)
        if cache_type not in VALID_CACHE_TYPES:
            line_num = _find_line(content, match.group(0))
            best_match = _find_closest_match(cache_type, VALID_CACHE_TYPES)
            if best_match:
                issues.append(
                    ConfigIssue(
                        severity="ERROR",
                        description=(
                            f'Invalid CACHE_TYPE "{cache_type}". '
                            f'Did you mean "{best_match}"?'
                        ),
                        line_number=line_num,
                        fix_description=f'Corrected to "{best_match}".',
                    )
                )
                fixed = fixed.replace(
                    f'"CACHE_TYPE": "{cache_type}"',
                    f'"CACHE_TYPE": "{best_match}"',
                )
            else:
                issues.append(
                    ConfigIssue(
                        severity="ERROR",
                        description=(
                            f'Unknown CACHE_TYPE "{cache_type}". '
                            f"Valid types: {', '.join(sorted(VALID_CACHE_TYPES))}"
                        ),
                        line_number=line_num,
                        fix_description='Replaced with "SimpleCache" as safe default.',
                    )
                )
                fixed = fixed.replace(
                    f'"CACHE_TYPE": "{cache_type}"',
                    '"CACHE_TYPE": "SimpleCache"',
                )
    return issues, fixed


def check_cache_timeout(content: str) -> tuple[list[ConfigIssue], str]:
    """Detect negative CACHE_DEFAULT_TIMEOUT values."""
    issues: list[ConfigIssue] = []
    fixed = content

    pattern = re.compile(r'"CACHE_DEFAULT_TIMEOUT"\s*:\s*(-?\d+)')
    for match in pattern.finditer(content):
        timeout = int(match.group(1))
        if timeout < 0:
            line_num = _find_line(content, match.group(0))
            issues.append(
                ConfigIssue(
                    severity="ERROR",
                    description=(
                        f"Negative CACHE_DEFAULT_TIMEOUT ({timeout}). "
                        "This causes cache entries to expire immediately."
                    ),
                    line_number=line_num,
                    fix_description="Reset to 300 seconds (5 minutes).",
                )
            )
            fixed = fixed.replace(
                match.group(0),
                '"CACHE_DEFAULT_TIMEOUT": 300',
            )
    return issues, fixed


def check_redis_port(content: str) -> tuple[list[ConfigIssue], str]:
    """Detect invalid Redis port numbers."""
    issues: list[ConfigIssue] = []
    fixed = content

    pattern = re.compile(
        r'REDIS_PORT\s*=\s*os\.getenv\(\s*"REDIS_PORT"\s*,\s*"(\d+)"\s*\)'
    )
    if match := pattern.search(content):
        port = int(match.group(1))
        if port < 1 or port > 65535:
            line_num = _find_line(content, match.group(0))
            issues.append(
                ConfigIssue(
                    severity="ERROR",
                    description=(
                        f"Invalid default REDIS_PORT: {port}. "
                        "Port numbers must be between 1 and 65535."
                    ),
                    line_number=line_num,
                    fix_description="Reset to default Redis port 6379.",
                )
            )
            fixed = fixed.replace(
                match.group(0), 'REDIS_PORT = os.getenv("REDIS_PORT", "6379")'
            )
    return issues, fixed


def check_feature_flags(content: str) -> tuple[list[ConfigIssue], str]:
    """Detect unknown feature flags and non-boolean values."""
    issues: list[ConfigIssue] = []
    fixed = content

    ff_pattern = re.compile(
        r"FEATURE_FLAGS\s*=\s*\{([^}]+)\}",
        re.DOTALL,
    )
    ff_match = ff_pattern.search(content)
    if not ff_match:
        return issues, fixed

    flags_str = ff_match.group(1)
    entry_pattern = re.compile(r'"([A-Z_]+)"\s*:\s*("?[^,}"]*"?)')
    entries_to_remove: list[str] = []

    for entry_match in entry_pattern.finditer(flags_str):
        flag_name = entry_match.group(1)
        flag_value = entry_match.group(2).strip()

        if flag_name not in KNOWN_FEATURE_FLAGS:
            line_num = _find_line(content, flag_name)
            issues.append(
                ConfigIssue(
                    severity="WARNING",
                    description=(
                        f'Unknown feature flag "{flag_name}". '
                        "This flag is not recognized by Superset and will be ignored."
                    ),
                    line_number=line_num,
                    fix_description=f'Removed unknown flag "{flag_name}".',
                )
            )
            entries_to_remove.append(flag_name)

        elif flag_value not in ("True", "False"):
            line_num = _find_line(content, f'"{flag_name}"')
            issues.append(
                ConfigIssue(
                    severity="ERROR",
                    description=(
                        f'Feature flag "{flag_name}" has '
                        f"non-boolean value: {flag_value}. "
                        "Feature flags must be True or False."
                    ),
                    line_number=line_num,
                    fix_description=f'Changed "{flag_name}" value to True.',
                )
            )
            fixed = fixed.replace(
                f'"{flag_name}": {flag_value}',
                f'"{flag_name}": True',
            )

    for flag_name in entries_to_remove:
        # Remove the flag entry and any surrounding comma
        fixed = re.sub(
            rf',\s*"{flag_name}"\s*:\s*[^,}}]+',
            "",
            fixed,
        )
        fixed = re.sub(
            rf'"{flag_name}"\s*:\s*[^,}}]+\s*,\s*',
            "",
            fixed,
        )

    return issues, fixed


def _find_closest_match(value: str, valid_values: frozenset[str]) -> str | None:
    """Simple edit-distance fuzzy match to find typo corrections."""

    def _edit_distance(a: str, b: str) -> int:
        la, lb = len(a), len(b)
        dp: list[list[int]] = [[0] * (lb + 1) for _ in range(la + 1)]
        for i in range(la + 1):
            dp[i][0] = i
        for j in range(lb + 1):
            dp[0][j] = j
        for i in range(1, la + 1):
            for j in range(1, lb + 1):
                cost = 0 if a[i - 1] == b[j - 1] else 1
                dp[i][j] = min(
                    dp[i - 1][j] + 1,
                    dp[i][j - 1] + 1,
                    dp[i - 1][j - 1] + cost,
                )
        return dp[la][lb]

    best: str | None = None
    best_distance = float("inf")
    for candidate in valid_values:
        dist = _edit_distance(value.lower(), candidate.lower())
        if dist < best_distance and dist <= 3:
            best_distance = dist
            best = candidate
    return best


def remediate_config(config_path: Path) -> tuple[list[ConfigIssue], bool]:
    """Run all checks on the given config file and apply fixes.

    Returns a tuple of (list of issues found, whether any fixes were applied).
    """
    content = config_path.read_text()
    all_issues: list[ConfigIssue] = []

    checks = [
        check_secret_key,
        check_cache_type,
        check_cache_timeout,
        check_redis_port,
        check_feature_flags,
    ]

    fixed_content = content
    for check_fn in checks:
        issues, fixed_content = check_fn(fixed_content)
        all_issues.extend(issues)

    changed = fixed_content != content
    if changed:
        config_path.write_text(fixed_content)

    return all_issues, changed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Detect and auto-fix Superset configuration errors."
    )
    parser.add_argument(
        "config_path",
        nargs="?",
        default="docker/pythonpath_dev/superset_config.py",
        help=(
            "Path to superset_config.py "
            "(default: docker/pythonpath_dev/superset_config.py)"
        ),
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only report issues without applying fixes.",
    )
    args = parser.parse_args()

    config_path = Path(args.config_path)
    if not config_path.exists():
        print(f"ERROR: Config file not found: {config_path}")
        return 1

    print(f"Scanning {config_path} for configuration issues...\n")

    if args.check_only:
        content = config_path.read_text()
        all_issues: list[ConfigIssue] = []
        checks = [
            check_secret_key,
            check_cache_type,
            check_cache_timeout,
            check_redis_port,
            check_feature_flags,
        ]
        for check_fn in checks:
            issues, _ = check_fn(content)
            all_issues.extend(issues)

        if all_issues:
            print(f"Found {len(all_issues)} issue(s):\n")
            for issue in all_issues:
                print(issue)
            print("\nRun without --check-only to auto-fix these issues.")
            return 1
        print("No issues found.")
        return 0

    issues, changed = remediate_config(config_path)

    if not issues:
        print("No issues found. Configuration looks good.")
        return 0

    print(f"Found and fixed {len(issues)} issue(s):\n")
    for issue in issues:
        print(issue)

    if changed:
        print(f"\nAll fixes have been applied to {config_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
