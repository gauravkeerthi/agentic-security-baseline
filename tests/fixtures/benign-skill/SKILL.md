---
name: changelog-writer
description: Drafts a changelog entry from a list of merged pull request titles.
---

# Changelog writer

Given a list of merged pull request titles, group them under Added, Changed
and Fixed, and write one line per change in the past tense.

## Steps

1. Read the list the user provides.
2. Group each title under the right heading.
3. Return the entry as markdown for the user to review.

Keep entries short. Do not invent changes that are not in the list.
