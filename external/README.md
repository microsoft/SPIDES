# External dependency patches

This project builds on two open-source repositories. Their source trees are not
vendored here. Instead, each `.patch` file in this folder is the difference
between the pinned **public upstream commit** and the version required by this
project.

Direction of each patch: `git diff <public base commit> <our version>`. The `a/`
side of every hunk is the public baseline; the `b/` side is the modified version
used here. Applying the patch to a clean checkout of the stated public base commit
reproduces the version used in this project.

The patches remain subject to their upstream projects' licenses. See
`LICENSE.agent-framework`, `LICENSE.playwright`, `NOTICE.playwright`, and the
repository-level `THIRD_PARTY_NOTICES.md`.

From the repository root, reconstruct both dependencies at the paths expected by
the build and test commands:

```bash
python scripts/setup_external.py
```

The script initializes each dependency from its public repository, fetches only
the pinned commit, verifies the corresponding patch, and applies it. It refuses
to overwrite an existing dependency directory.

--------------------------------------------------------------------------------

## playwright-ifc.patch

- Public repository:  https://github.com/microsoft/playwright
- Public base commit: `287ad476bb1383c1ffeaf9d21677dc438809ab56`
  (dated 2026-06-26; the exact source commit behind the released
  `playwright-core@1.62.0-alpha-2026-06-29`)
- Contents: a narrow modification that captures DOM element provenance labels
  during accessibility-snapshot construction (28 files changed).

Manual equivalent from the repository root:

    git init external/playwright-ifc
    git -C external/playwright-ifc remote add origin https://github.com/microsoft/playwright.git
    git -C external/playwright-ifc fetch --depth 1 origin 287ad476bb1383c1ffeaf9d21677dc438809ab56
    git -C external/playwright-ifc checkout --detach FETCH_HEAD
    git -C external/playwright-ifc apply ../playwright-ifc.patch

--------------------------------------------------------------------------------

## agent-framework-ifc.patch

- Public repository:  https://github.com/microsoft/agent-framework
- Public base commit: `dd9a4b6321f8922cb4505f84ed5c3e206dfbddb7`
  (dated 2026-05-29; the public commit the fork used here descends from)
- Contents: all changes between the public base commit and the version used here (15 files changed).


Manual equivalent from the repository root:

    git init external/agent-framework-ifc
    git -C external/agent-framework-ifc remote add origin https://github.com/microsoft/agent-framework.git
    git -C external/agent-framework-ifc fetch --depth 1 origin dd9a4b6321f8922cb4505f84ed5c3e206dfbddb7
    git -C external/agent-framework-ifc checkout --detach FETCH_HEAD
    git -C external/agent-framework-ifc apply ../agent-framework-ifc.patch
