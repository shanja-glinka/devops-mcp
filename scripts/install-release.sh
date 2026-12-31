#!/usr/bin/env bash

set -Eeuo pipefail

DEFAULT_REPOSITORY="shanja-glinka/devops-mcp"
DEFAULT_PREFIX="/opt/devops-mcp"

repository="${DEVOPS_MCP_REPOSITORY:-$DEFAULT_REPOSITORY}"
prefix="${DEVOPS_MCP_PREFIX:-$DEFAULT_PREFIX}"
version=""
rollback_version=""
use_sudo=0
temporary_directory=""
staging_directory=""
install_lock_directory=""
install_lock_owner=""
install_lock_acquired=0

usage() {
  cat <<'USAGE'
Install an exact devops-mcp GitHub Release or atomically roll back to one
already present on the server.

Usage:
  install-release.sh --version vX.Y.Z [--repo OWNER/REPO] [--prefix /opt/devops-mcp]
  install-release.sh --rollback vX.Y.Z [--prefix /opt/devops-mcp]

Options:
  --version TAG     Exact SemVer release tag to download; "latest" is rejected.
  --rollback TAG    Switch current to an already installed exact release.
  --repo REPO       GitHub repository (default: shanja-glinka/devops-mcp).
  --prefix PATH     Installation root (default: /opt/devops-mcp).
  -h, --help        Show this help.

The download uses the caller's authenticated `gh` session. If PREFIX is not
writable, only filesystem and npm installation commands are elevated via sudo.
The caller's resolved Node.js binary and npm CLI are reused, including nvm/asdf
installations that are absent from sudo's secure_path.
USAGE
}

die() {
  printf 'install-release: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command is missing: $1"
}

is_exact_version() {
  [[ "$1" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]
}

run_privileged() {
  if (( use_sudo )); then
    sudo -- "$@"
  else
    "$@"
  fi
}

release_install_lock() {
  (( install_lock_acquired )) || return 0

  local observed_owner=""
  if observed_owner="$(run_privileged cat -- "$install_lock_directory/owner" 2>/dev/null)" && \
    [[ "$observed_owner" == "$install_lock_owner" ]]; then
    run_privileged rm -rf -- "$install_lock_directory" >/dev/null 2>&1 || \
      printf 'install-release: warning: failed to remove owned install lock %s\n' \
        "$install_lock_directory" >&2
  elif [[ ! -e "$install_lock_directory/owner" ]]; then
    run_privileged rmdir -- "$install_lock_directory" >/dev/null 2>&1 || \
      printf 'install-release: warning: failed to remove incomplete owned install lock %s\n' \
        "$install_lock_directory" >&2
  else
    printf 'install-release: warning: install lock ownership changed; leaving %s untouched\n' \
      "$install_lock_directory" >&2
  fi
  install_lock_acquired=0
}

cleanup() {
  local status=$?
  if [[ -n "$temporary_directory" ]]; then
    rm -rf -- "$temporary_directory" >/dev/null 2>&1 || true
  fi
  if [[ -n "$staging_directory" ]]; then
    run_privileged rm -rf -- "$staging_directory" >/dev/null 2>&1 || true
  fi
  release_install_lock
  exit "$status"
}

trap cleanup EXIT

while (($# > 0)); do
  case "$1" in
    --version)
      (($# >= 2)) || die "--version requires a value"
      version="$2"
      shift 2
      ;;
    --rollback)
      (($# >= 2)) || die "--rollback requires a value"
      rollback_version="$2"
      shift 2
      ;;
    --repo)
      (($# >= 2)) || die "--repo requires a value"
      repository="$2"
      shift 2
      ;;
    --prefix)
      (($# >= 2)) || die "--prefix requires a value"
      prefix="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[[ -z "$version" || -z "$rollback_version" ]] || die "use either --version or --rollback, not both"
[[ -n "$version" || -n "$rollback_version" ]] || die "an exact --version or --rollback tag is required"
[[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "invalid GitHub repository: $repository"
[[ "$prefix" == /* && "$prefix" != "/" ]] || die "--prefix must be an absolute path other than /"
[[ "$prefix" != *$'\n'* && "$prefix" != *$'\r'* ]] || die "--prefix must be a single line"

selected_version="${version:-$rollback_version}"
is_exact_version "$selected_version" || die "expected an exact SemVer tag such as v0.2.0; got $selected_version"

require_command node
node_launcher="$(type -P node)" || die "cannot resolve the Node.js executable"
node_command="$("$node_launcher" -p 'process.execPath')" || die "cannot resolve the Node.js runtime"
[[ "$node_command" == /* && -x "$node_command" ]] || die "resolved Node.js runtime is not executable: $node_command"
node_major="$("$node_command" -p 'Number(process.versions.node.split(".")[0])')" || die "cannot determine Node.js version"
[[ "$node_major" =~ ^[0-9]+$ ]] || die "cannot parse Node.js major version: $node_major"
(( node_major >= 22 )) || die "Node.js 22 or newer is required; found $("$node_command" --version)"

prefix_parent="$(dirname -- "$prefix")"
if { [[ -d "$prefix" ]] && [[ ! -w "$prefix" ]]; } || { [[ ! -d "$prefix" ]] && [[ ! -w "$prefix_parent" ]]; }; then
  require_command sudo
  sudo -v
  use_sudo=1
fi

releases_directory="$prefix/releases"
current_link="$prefix/current"
release_directory="$releases_directory/$selected_version"
install_lock_directory="$prefix/.install.lock"

run_privileged mkdir -p -- "$releases_directory"
if [[ -e "$current_link" && ! -L "$current_link" ]]; then
  die "$current_link exists and is not a symbolic link"
fi

verify_installed_release() {
  local directory="$1"
  local expected_version="${2#v}"
  local executable="$directory/bin/devops-mcp"
  [[ -x "$executable" ]] || die "installed CLI is missing or not executable: $executable"
  local reported_version
  reported_version="$("$executable" --version)" || die "installed CLI smoke test failed: $executable --version"
  if [[ "$reported_version" != "$expected_version" && "$reported_version" != "devops-mcp $expected_version" ]]; then
    die "$executable reported '$reported_version', expected '$expected_version'"
  fi
}

install_runtime_wrapper() {
  local directory="$1"
  local executable="$directory/bin/devops-mcp"
  local entrypoint="$directory/lib/node_modules/devops-mcp/dist/index.js"
  [[ -f "$entrypoint" ]] || die "installed package entrypoint is missing: $entrypoint"
  run_privileged "$node_command" -e '
    const fs = require("node:fs");
    const executable = process.argv[1];
    const node = process.argv[2];
    const single = String.fromCharCode(39);
    const quotedNode = single + node.split(single).join(single + "\"" + single + "\"" + single) + single;
    const content = [
      "#!/bin/sh",
      "set -eu",
      "script_dir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)",
      "exec " + quotedNode + " \"$script_dir/../lib/node_modules/devops-mcp/dist/index.js\" \"$@\"",
      ""
    ].join("\n");
    fs.rmSync(executable, { force: true });
    fs.writeFileSync(executable, content, { mode: 0o755 });
    fs.chmodSync(executable, 0o755);
  ' "$executable" "$node_command"
}

activate_release() {
  local target_version="$1"
  local temporary_link="$prefix/.current.$$.tmp"
  run_privileged rm -f -- "$temporary_link"
  run_privileged ln -s -- "releases/$target_version" "$temporary_link"
  run_privileged "$node_command" -e \
    'require("node:fs").renameSync(process.argv[1], process.argv[2])' \
    "$temporary_link" "$current_link"
  printf 'Activated %s -> %s\n' "$current_link" "releases/$target_version"
}

acquire_install_lock() {
  local timeout_seconds=120
  local deadline=$(( $(date +%s) + timeout_seconds ))
  local observed_owner=""
  local owner_pid=""
  local owner_state=0
  local missing_lock=0

  install_lock_owner="$$:${RANDOM}${RANDOM}.$(date +%s)"

  while true; do
    if run_privileged mkdir -m 700 -- "$install_lock_directory" 2>/dev/null; then
      install_lock_acquired=1
      if ! run_privileged "$node_command" -e '
        const fs = require("node:fs");
        fs.writeFileSync(process.argv[1], process.argv[2] + "\n", {
          flag: "wx",
          mode: 0o600
        });
      ' "$install_lock_directory/owner" "$install_lock_owner"; then
        die "cannot initialize install lock at $install_lock_directory"
      fi
      return 0
    fi

    if run_privileged test -L "$install_lock_directory"; then
      die "refusing symbolic-link install lock: $install_lock_directory"
    fi
    if ! run_privileged test -d "$install_lock_directory"; then
      # The publisher can release between our failed mkdir and the stat.
      # Retry once on disappearance. A persistent failure is not contention.
      if (( ! missing_lock )) && ! run_privileged test -e "$install_lock_directory"; then
        missing_lock=1
        continue
      fi
      die "cannot acquire install lock at $install_lock_directory"
    fi
    missing_lock=0

    observed_owner="$(run_privileged cat -- "$install_lock_directory/owner" 2>/dev/null || true)"
    if [[ -n "$observed_owner" ]]; then
      if [[ ! "$observed_owner" =~ ^([0-9]+):[A-Za-z0-9._-]+$ ]]; then
        die "malformed install lock at $install_lock_directory; inspect it before removing it"
      fi
      owner_pid="${BASH_REMATCH[1]}"
      owner_state=0
      "$node_command" -e '
        const pid = Number(process.argv[1]);
        try {
          process.kill(pid, 0);
        } catch (error) {
          if (error && error.code === "EPERM") process.exit(0);
          if (error && error.code === "ESRCH") process.exit(3);
          process.exit(4);
        }
      ' "$owner_pid" || owner_state=$?
      case "$owner_state" in
        0) ;;
        3)
          # A finished owner may have released or handed off the lock.
          if [[ "$(run_privileged cat -- "$install_lock_directory/owner" 2>/dev/null || true)" != "$observed_owner" ]] &&
            (( $(date +%s) < deadline )); then
            continue
          fi
          die "stale install lock at $install_lock_directory (owner PID $owner_pid is not running); inspect it before removing it"
          ;;
        *)
          die "cannot validate owner PID $owner_pid for install lock $install_lock_directory"
          ;;
      esac
    fi

    if (( $(date +%s) >= deadline )); then
      if [[ -n "$owner_pid" ]]; then
        die "timed out waiting for install lock $install_lock_directory held by PID $owner_pid"
      fi
      die "timed out waiting for incomplete install lock $install_lock_directory; inspect it before removing it"
    fi
    sleep 0.1
  done
}

publish_release() {
  local source_directory="$1"
  local destination_directory="$2"

  if ! run_privileged "$node_command" -e '
    const fs = require("node:fs");
    const source = process.argv[1];
    const destination = process.argv[2];
    try {
      fs.lstatSync(destination);
      process.exit(73);
    } catch (error) {
      if (!error || error.code !== "ENOENT") throw error;
    }
    fs.renameSync(source, destination);
  ' "$source_directory" "$destination_directory"; then
    die "cannot publish $source_directory as $destination_directory without replacing an existing path"
  fi
}

if [[ -n "$rollback_version" ]]; then
  acquire_install_lock
  [[ -d "$release_directory" ]] || die "cannot roll back: release is not installed at $release_directory"
  verify_installed_release "$release_directory" "$rollback_version"
  activate_release "$rollback_version"
  printf 'Rollback complete. Restart the MCP process or client to load %s.\n' "$rollback_version"
  exit 0
fi

require_command npm
npm_launcher="$(type -P npm)" || die "cannot resolve the npm executable"
npm_root="$("$npm_launcher" root --global)" || die "cannot locate the global npm installation"
npm_cli="$npm_root/npm/bin/npm-cli.js"
[[ "$npm_cli" == /* && -f "$npm_cli" ]] || die "cannot locate npm CLI: $npm_cli"

require_command gh
require_command tar
if command -v sha256sum >/dev/null 2>&1; then
  checksum_command=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  checksum_command=(shasum -a 256)
else
  die "sha256sum or shasum is required"
fi

gh auth status --hostname github.com >/dev/null 2>&1 || \
  die "GitHub CLI is not authenticated; run 'gh auth login' as the current user"

temporary_directory="$(mktemp -d "${TMPDIR:-/tmp}/devops-mcp-release.XXXXXX")"
download_directory="$temporary_directory/download"
mkdir -p -- "$download_directory"

printf 'Downloading exact release %s from %s...\n' "$version" "$repository"
gh release download "$version" \
  --repo "$repository" \
  --pattern 'devops-mcp-*.tgz' \
  --pattern 'SHA256SUMS' \
  --dir "$download_directory" \
  --clobber

shopt -s nullglob
archives=("$download_directory"/devops-mcp-*.tgz)
shopt -u nullglob
(( ${#archives[@]} == 1 )) || die "release must contain exactly one devops-mcp-*.tgz archive"
archive="${archives[0]}"
checksum_file="$download_directory/SHA256SUMS"
[[ -f "$checksum_file" ]] || die "release is missing SHA256SUMS"

archive_name="$(basename -- "$archive")"
if ! expected_checksum="$(awk -v name="$archive_name" '
  {
    file = $2
    sub(/^\*/, "", file)
    if (file == name) {
      print $1
      matches += 1
    }
  }
  END { if (matches != 1) exit 1 }
' "$checksum_file")"; then
  die "SHA256SUMS must contain exactly one checksum for $archive_name"
fi
[[ "$expected_checksum" =~ ^[0-9A-Fa-f]{64}$ ]] || die "invalid SHA-256 value for $archive_name"
actual_checksum="$("${checksum_command[@]}" "$archive" | awk '{print $1}')"
actual_checksum_lower="$(printf '%s' "$actual_checksum" | tr '[:upper:]' '[:lower:]')"
expected_checksum_lower="$(printf '%s' "$expected_checksum" | tr '[:upper:]' '[:lower:]')"
[[ "$actual_checksum_lower" == "$expected_checksum_lower" ]] || die "SHA-256 mismatch for $archive_name"

package_version="$(tar -xOf "$archive" package/package.json | "$node_command" -e '
  let input = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => { input += chunk; });
  process.stdin.on("end", () => { process.stdout.write(JSON.parse(input).version); });
')" || die "cannot read package.json from $archive_name"
[[ "$package_version" == "${version#v}" ]] || \
  die "archive version $package_version does not match requested release ${version#v}"

if [[ ! -d "$release_directory" ]]; then
  staging_directory="$releases_directory/.${version}.staging.$$"
  run_privileged rm -rf -- "$staging_directory"
  run_privileged mkdir -p -- "$staging_directory"
  run_privileged "$node_command" "$npm_cli" install \
    --global \
    --prefix "$staging_directory" \
    --ignore-scripts \
    --omit=dev \
    --no-audit \
    --no-fund \
    "$archive"
  install_runtime_wrapper "$staging_directory"
  verify_installed_release "$staging_directory" "$version"
fi

acquire_install_lock
if [[ -d "$release_directory" ]]; then
  verify_installed_release "$release_directory" "$version"
  printf 'Release %s is already installed; reusing the verified directory.\n' "$version"
  if [[ -n "$staging_directory" ]]; then
    run_privileged rm -rf -- "$staging_directory"
    staging_directory=""
  fi
else
  [[ -n "$staging_directory" ]] || die "release staging directory is missing for $version"
  publish_release "$staging_directory" "$release_directory"
  staging_directory=""
fi

activate_release "$version"
printf 'Install complete. Restart the MCP process or client to load %s.\n' "$version"
