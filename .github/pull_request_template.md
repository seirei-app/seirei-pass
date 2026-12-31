Closes #

## Why

## What changed

## Scope

## Tradeoffs

## Blast Radius

## Verification

<!--
Show the changed behavior running at the head commit of this pull request, with test data that you
generated for it. "Tests pass" alone is not evidence. The rules for each change type and for privacy:
https://github.com/seirei-app/seirei-pass/blob/main/docs/design-principles.md#prove-that-a-change-works

Fill in every line and every part, and delete every comment in this section. If the spec IDs, the
captures, or "Not checked" do not apply, write "None:" and the reason.
Then run: scripts/check --pr <number>

A pull request that changes only documentation needs only the change type, both commits, and the
machine. It can delete the rest of this section.
-->

<!--
Change type: one or more of these, with commas between them:
Crypto or vault format, Sync server, CLI, Extension, Desktop UI, Repository tooling, Docs only
Spec IDs: the rules in docs/specs that this change covers, such as VF-3.
Base commit: the full hash that "git merge-base origin/main HEAD" prints. If the base branch of the
pull request is not main, use that branch in the command. Keep the heading "Before (main)".
Head commit: the full hash of the last commit. Run the proof again after each push.
Machine: the one computer where everything ran, its operating system, and its processor.
-->

- Change type:
- Spec IDs:
- Base commit:
- Head commit:
- Machine:

### Commands

<!-- The exact commands, between two lines with ```, so that a reviewer can repeat them. -->

### Before (main)

<!-- What the commands printed at the base commit, between two lines with ```.
If the behavior does not exist there, write "Not on main:" and what is missing. -->

### After (branch)

<!-- What the commands printed at the head commit, between two lines with ```. With more than one
change type, put the result of each one under a heading such as "#### Sync server". -->

### Captures

<!-- Scan each image or video first, and never commit it. Then attach it. The text after "#" says
what it shows: gh pr edit <number> --attach './a.png#Before: the unlock window'
Desktop UI needs one screenshot from before and one from after the change, with such a text. Take both
on the computer in the Machine line. -->

### Not checked

<!-- What you did not check, and why. -->
