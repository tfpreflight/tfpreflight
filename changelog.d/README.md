# Changelog fragments

One file per pull request, named `<pr-number>-<short-name>.md`, holding the lines that pull request adds to the changelog (each starting with `- `). This stops two pull requests from editing the same lines of `CHANGELOG.md`.

At release time the fragments are copied into the new version's section of `CHANGELOG.md` and deleted. Until a script does that, whoever cuts the release does it by hand.
