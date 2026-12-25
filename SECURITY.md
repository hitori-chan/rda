# Security

Only the latest release gets fixes.

**Report privately**, with [GitHub's
form](https://github.com/hitori-chan/rda/security/advisories/new), what
lets somebody else's file or program reach beyond the analysis:

- a binary or a workspace's `.rda.toml` that makes rda run a program, or
  read or write files it wasn't asked to
- another user of the machine getting answers from an IDA process that rda
  started: it listens on 127.0.0.1 and wants a token only you can read

A crash, a hang or a wrong answer, also of a malformed file, is [an
ordinary issue](https://github.com/hitori-chan/rda/issues/new/choose). A
flaw in IDA itself goes to Hex-Rays, one in ida-nexus to [its own
project](https://github.com/HexRaysSA/ida-nexus).

`rda py` and `rda batch` run what you give them, with your rights. Read a
file of commands that somebody sent you before you run it: any line of it
may be `py`.
