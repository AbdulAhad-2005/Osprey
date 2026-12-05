# Shared by the public source installer and developer setup.
osprey_python_supported() {
  "$1" -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1
}

resolve_local_venv_python() {
  local candidate
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && osprey_python_supported "$candidate"; then
      command -v "$candidate"
      return 0
    fi
  done
  echo "Python 3.11 or newer was not found. Install a supported Python, or use Docker." >&2
  return 1
}
