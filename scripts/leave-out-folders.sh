# shellcheck shell=bash
# Read in by build-ios.sh and build-android.sh: the library names no folder of the computer it was built on.
# The name of each folder becomes as many x, so nothing in the file moves. They stand in texts of errors, and none of them exists on a phone.

# leave_out_folders <folder of core> <library, or folder with libraries>...
leave_out_folders() {
  local core="$1" folder
  shift
  # The longest first: most of them lie in the home folder.
  for folder in "${CARGO_TARGET_DIR:-}" "$core" "${CARGO_HOME:-}" "${RUSTUP_HOME:-}" "$HOME"; do
    [[ ${#folder} -gt 1 ]] || continue
    find "$@" -type f \( -name '*.so' -o -name '*.a' \) -exec \
      env FOLDER="$folder" perl -pi -e 's{\Q$ENV{FOLDER}\E(?=/)}{"/" . "x" x (length($ENV{FOLDER}) - 1)}ge' {} +
  done
  if grep -rqaF -- "$HOME/" "$@"; then echo "WARNING: $* still names folders of this computer" >&2; fi
}
