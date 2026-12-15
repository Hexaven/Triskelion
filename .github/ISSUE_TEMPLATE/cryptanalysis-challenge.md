---
name: Open cryptanalysis challenge
about: Report a reproducible reduced-round or mode-level Triskelion finding
title: "[Cryptanalysis] "
labels: ""
assignees: ""
---

## Challenge

Select one or more:

- [ ] C1 — permutation distinguisher on $P_R$, $R \in \{2,\dots,6\}$
- [ ] C2 — exact MILP/SAT differential or linear bounds for a proposed
      16-bit scaled model
- [ ] C3 — valid division-property/integral trail on
      $P_R$, $R \in \{3,4,5\}$
- [ ] C4 — rotational-XOR characteristic on
      $P_R$, $R \in \{3,4,5\}$
- [ ] C5 — exact-mode or reduced-round AEAD key-recovery/forgery result

## Revision and environment

- Commit or release:
- Triskelion variant:
- Build/tool versions:
- OS/architecture:

## Reproduction

Provide a deterministic input, script, command, or mathematical model that
allows the finding to be independently verified.

```text
Paste or link the exact reproduction here.
```

## Claimed result

Describe the attack, distinguisher, bound, or proof clearly. Distinguish
single-witness empirical observations from proven lower/upper bounds.

## Evidence

Include:

- round count;
- input/output differences, masks, or cube definition;
- probability or complexity estimate;
- expected and observed values;
- assumptions and limitations;
- relevant output, logs, or source code.

## Security impact

Explain what is affected and, equally important, what is not affected.
