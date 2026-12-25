"""fixbench: an independent exploit-replay benchmark for security auto-fix loops.

The harness drives a pluggable *fixer* over each labelled vulnerability in the
vuln-shop target, then replays a real exploit against the running, patched app to
tell a true fix from one that only clears the scanner finding.
"""
__all__ = []
