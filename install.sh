#!/bin/sh
# Install OpenHack from MathBorgess/OpenHack (source clone via --source, or a published fork release).
# No sudo or shell-profile edits. Pentests need Docker: if it is missing, this prints where to get it.
# It never downloads or installs Docker.
set -eu

fail() { printf 'OpenHack: %s\n' "$*" >&2; exit 1; }
usage() {
  printf '%s\n' \
    'Usage: install.sh [--source [--branch main] [--dir /absolute/path]] [--version 2.1.1] [--install-dir /absolute/path]' \
    'Defaults: repo MathBorgess/OpenHack, version 2.1.1 (or --source from main into $HOME/.local/share/openhack), bin in $HOME/.local/bin.'
}
cleanup() {
  [ -z "${work:-}" ] || rm -rf "$work"
  [ -z "${pending:-}" ] || rm -f "$pending"
}
# Any Docker runtime pentests can use: Docker Desktop, OrbStack, Colima or a docker CLI.
docker_present() {
  command -v docker >/dev/null 2>&1 || command -v colima >/dev/null 2>&1 \
    || [ -d /Applications/Docker.app ] || [ -d /Applications/OrbStack.app ]
}
docker_note() {
  docker_present && return 0
  printf '\nPentests run in a Docker sandbox, and Docker is not installed.\n'
  printf '%s\n' 'Get Docker when you want to run one: https://docs.docker.com/get-started/get-docker/'
}
download() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 15 --max-time 300 --retry 3 -fsSL "$1" -o "$2"
}
install_from_source() {
  repo=$1
  branch=$2
  source_dir=$3
  install_dir=$4
  remote="https://github.com/$repo.git"

  for tool in git bun mktemp mkdir chmod mv rm; do
    command -v "$tool" >/dev/null 2>&1 || fail "Required tool not found for --source install: $tool"
  done
  case "$source_dir" in /*) ;; *) fail '--dir must be an absolute path' ;; esac
  printf '%s\n' "$branch" | awk '!/^[A-Za-z0-9._\/-]+$/ || /^-|\.\./ {exit 1} END {if (NR != 1) exit 1}' \
    || fail 'Invalid branch name.'

  if command -v openhack >/dev/null 2>&1; then
    openhack dashboard stop >/dev/null 2>&1 || true
  fi

  mkdir -p "$(dirname "$source_dir")"
  if [ -d "$source_dir/.git" ] || [ -f "$source_dir/.git" ]; then
    dirty=$(git -C "$source_dir" status --porcelain)
    [ -z "$dirty" ] || fail "Existing checkout at $source_dir has uncommitted changes. Commit or stash them, then re-run."
    printf 'Updating OpenHack (%s@%s) in %s…\n' "$repo" "$branch" "$source_dir"
    git -C "$source_dir" fetch "$remote" "+refs/heads/$branch:refs/remotes/openhack-fork/$branch" \
      || fail "Could not fetch $branch from $remote."
    if git -C "$source_dir" show-ref --verify --quiet "refs/heads/$branch"; then
      git -C "$source_dir" checkout "$branch" || fail "Could not switch to branch $branch."
      git -C "$source_dir" merge --ff-only "refs/remotes/openhack-fork/$branch" \
        || fail "Could not fast-forward $branch from $remote."
    else
      git -C "$source_dir" checkout -b "$branch" "refs/remotes/openhack-fork/$branch" \
        || fail "Could not check out branch $branch."
    fi
  else
    [ ! -e "$source_dir" ] || fail "Destination $source_dir already exists and is not a git clone."
    printf 'Cloning OpenHack (%s@%s) into %s…\n' "$repo" "$branch" "$source_dir"
    git clone --branch "$branch" "$remote" "$source_dir" \
      || fail "Could not clone $remote (branch $branch)."
  fi

  printf 'Installing dependencies and building OpenHack…\n'
  (cd "$source_dir" && bun install --frozen-lockfile && bun run build) \
    || fail "Could not build OpenHack in $source_dir."

  mkdir -p "$install_dir"
  [ ! -d "$install_dir/openhack" ] || fail 'The destination openhack is a directory.'
  rm -rf "$install_dir/openhack-licenses"
  pending=$(mktemp "$install_dir/.openhack.XXXXXX")
  escaped_dir=$(printf '%s' "$source_dir" | sed "s/'/'\\\\''/g")
  cat > "$pending" <<EOF
#!/bin/sh
exec bun '$escaped_dir/src/cli/index.ts' "\$@"
EOF
  chmod 755 "$pending"
  mv -f "$pending" "$install_dir/openhack"
  pending=

  printf 'Installed OpenHack (%s@%s) to %s/openhack\n' "$repo" "$branch" "$install_dir"
  case ":${PATH:-}:" in
    *:"$install_dir":*) printf 'Run: openhack\n' ;;
    *) printf 'Add this directory to your PATH: %s\nThen run: openhack\n' "$install_dir"
       if [ "$install_dir" = "$HOME/.local/bin" ]; then
         printf '%s\n' 'For this terminal: export PATH="$HOME/.local/bin:$PATH"'
       fi ;;
  esac
  printf '%s\n' "Future updates from $repo ($branch): openhack update"
  docker_note
}

main() {
  repo=${OPENHACK_REPO:-MathBorgess/OpenHack}
  mode=release
  branch=main
  version=2.1.1
  home_dir=${HOME:?HOME must be set}
  source_dir=$home_dir/.local/share/openhack
  install_dir=$home_dir/.local/bin
  work=
  pending=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --source) mode=source; shift ;;
      --branch) [ "$#" -ge 2 ] || fail '--branch requires a value'; branch=$2; shift 2 ;;
      --dir) [ "$#" -ge 2 ] || fail '--dir requires a value'; source_dir=$2; shift 2 ;;
      --version) [ "$#" -ge 2 ] || fail '--version requires a value'; version=${2#v}; shift 2 ;;
      --install-dir) [ "$#" -ge 2 ] || fail '--install-dir requires a value'; install_dir=$2; shift 2 ;;
      -h|--help) usage; return ;;
      *) fail "Unknown option: $1" ;;
    esac
  done
  printf '%s\n' "$repo" | awk '!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/ {exit 1} END {if (NR != 1) exit 1}' \
    || fail 'Invalid OPENHACK_REPO format (expected owner/repo).'
  case "$install_dir" in /*) ;; *) fail '--install-dir must be an absolute path' ;; esac
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if [ "$mode" = source ]; then
    install_from_source "$repo" "$branch" "$source_dir" "$install_dir"
    return
  fi
  # Release names become URL and archive path components; accept stable v2+ only.
  printf '%s\n' "$version" | awk -F. 'NF != 3 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ || $1 < 2 {exit 1} END {if (NR != 1) exit 1}' \
    || fail 'Use a stable version such as 2.1.1 (v2 or newer).'
  case "$(uname -s)" in
    Darwin) platform=darwin ;;
    Linux) platform=linux ;;
    *) fail 'This installer supports macOS and Linux. For Windows, download the ZIP from GitHub Releases.' ;;
  esac
  case "$(uname -m)" in
    arm64|aarch64) arch=arm64 ;;
    x86_64|amd64) arch=x64 ;;
    *) fail 'Unsupported processor. Supported architectures: ARM64 and x64.' ;;
  esac
  if [ "$platform" = linux ] && command -v ldd >/dev/null 2>&1; then
    if ldd --version 2>&1 | grep -qi musl; then
      fail 'These Linux downloads require glibc; Alpine/musl is not supported.'
    fi
  fi
  for tool in curl tar mktemp mkdir chmod mv rm; do
    command -v "$tool" >/dev/null 2>&1 || fail "Required system tool not found: $tool"
  done
  if command -v sha256sum >/dev/null 2>&1; then hash_tool=sha256sum
  elif command -v shasum >/dev/null 2>&1; then hash_tool=shasum
  else fail 'SHA-256 verification requires sha256sum or shasum.'; fi
  work=$(mktemp -d "${TMPDIR:-/tmp}/openhack-install.XXXXXX")
  name="openhack-$version-$platform-$arch"
  archive="$name.tar.gz"
  base="https://github.com/$repo/releases/download/v$version"
  printf 'Downloading OpenHack %s for %s-%s from %s…\n' "$version" "$platform" "$arch" "$repo"
  download "$base/$archive?download=1" "$work/$archive" \
    || fail "Could not download v$version for $platform-$arch. Check your connection and that this version is published at https://github.com/$repo/releases. Draft releases are not installable."
  download "$base/$archive.sha256?download=1" "$work/checksum" || fail 'Could not download the release checksum; nothing was installed.'
  expected=$(awk -v file="$archive" 'NR == 1 && NF == 2 && $2 == file && length($1) == 64 && $1 !~ /[^0-9a-f]/ {hash=$1} END {if(NR != 1 || hash == "") exit 1; print hash}' "$work/checksum") \
    || fail 'Invalid release checksum file; nothing was installed.'
  if [ "$hash_tool" = sha256sum ]; then actual=$(sha256sum "$work/$archive")
  else actual=$(shasum -a 256 "$work/$archive"); fi
  actual=${actual%% *}
  [ "$actual" = "$expected" ] || fail 'Checksum mismatch; nothing was installed.'
  # Stream only known members to files we create. Never extract archive paths to disk.
  tar -xOzf "$work/$archive" "$name/openhack" > "$work/openhack" \
    || fail 'The release archive is missing the executable.'
  [ -s "$work/openhack" ] || fail 'The release executable is empty.'
  for notice in LICENSE THIRD_PARTY_NOTICES.md BUN-LICENSE.md FONT-LICENSE.txt DEPENDENCY-LICENSES.txt; do
    tar -xOzf "$work/$archive" "$name/$notice" > "$work/$notice" \
      || fail "The release archive is missing $notice."
  done
  mkdir -p "$install_dir"
  [ ! -d "$install_dir/openhack" ] || fail 'The destination openhack is a directory.'
  notices="$install_dir/openhack-licenses"
  [ ! -L "$notices" ] || fail 'The license directory must not be a symlink.'
  mkdir -p "$notices"
  for notice in LICENSE THIRD_PARTY_NOTICES.md BUN-LICENSE.md FONT-LICENSE.txt DEPENDENCY-LICENSES.txt; do
    [ ! -d "$notices/$notice" ] || fail 'A license destination is a directory.'
    mv -f "$work/$notice" "$notices/$notice"
  done
  # Stage on the destination filesystem, then replace atomically (safe for upgrades).
  pending=$(mktemp "$install_dir/.openhack.XXXXXX")
  cat "$work/openhack" > "$pending"
  chmod 755 "$pending"
  mv -f "$pending" "$install_dir/openhack"
  pending=
  printf 'Installed OpenHack %s to %s/openhack\n' "$version" "$install_dir"
  case ":${PATH:-}:" in
    *:"$install_dir":*) printf 'Run: openhack\n' ;;
    *) printf 'Add this directory to your PATH: %s\nThen run: openhack\n' "$install_dir"
       if [ "$install_dir" = "$HOME/.local/bin" ]; then
         printf '%s\n' 'For this terminal: export PATH="$HOME/.local/bin:$PATH"'
       fi ;;
  esac
  printf '%s\n' 'License notices are in openhack-licenses beside the executable.'
  printf '%s\n' 'If upgrading, stop and restart the existing dashboard to use the new version.'
  docker_note
}
main "$@"
