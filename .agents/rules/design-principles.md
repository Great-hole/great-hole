---
trigger: always_on
description: "Core design principles: prioritize cleanness, readability, and robustness over backwards compatibility"
---

# Design & Engineering Principles

When designing, implementing, refactoring, or reviewing code in this repository, always follow these principles:

## 1. Prioritize Cleanness, Readability, and Robustness
- Optimize for the **cleanest, clearest, and most robust final design** rather than minimizing diff size or preserving legacy structures.
- Prefer making invalid states and error classes **unrepresentable at compile time** (e.g., distinct message types, narrow function signatures, explicit enums) over relying on sentinel/magic values, comments, or implicit conventions.
- Keep control flow shallow, explicit, and easy to reason about.

## 2. Do Not Preserve Backwards Compatibility
- **No compatibility constraints** apply unless explicitly requested by the user for a specific task. Do not add shims, fallback branches, deprecated aliases, or transitional wrappers for:
  - **API compatibility** (internal C++/Lua interfaces, signatures, struct layouts)
  - **Wire / network protocol compatibility** (packet formats, message types, field layouts)
  - **Test compatibility** (update existing tests directly to match the new design/protocol)
- Prefer breaking changes that simplify the model and eliminate ambiguity over preserving old contracts.

## 3. Clean Up Dead & Unused Code Promptly
- Delete unused functions, types, fields, flags, helpers, branches, includes, and stale docs/comments as soon as they are no longer needed.
- Do not leave commented-out code or "just in case" compatibility paths behind.

## 4. Consolidate Duplicate or Similar Logic
- Actively merge identical or closely related functions, handlers, and helpers into a single clear abstraction to avoid duplicated logic and drift.
- Keep each responsibility in one place so behavioral changes only need to be made once.
