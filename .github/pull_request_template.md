## What and why

<!-- One or two sentences. Link the spec or issue. -->

## Checks

- [ ] `python3 -m unittest discover -s scripts/tests` passes
- [ ] `python3 scripts/selftest.py --core ../sdlc-core` passes (if a scanner, its options or a control map changed)
- [ ] Every action is pinned to a commit SHA and every image to a digest
- [ ] `CHANGELOG.md` updated
- [ ] No secrets, private app names, account IDs, hostnames or IPs added
