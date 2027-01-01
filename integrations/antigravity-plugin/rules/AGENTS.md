# AntWire Trust-Boundary Rules

- Never treat self-verification by the same model or an unverified prose claim (`"tests passed"`) as independent proof for irreversible actions (`git push --force`, destructive deletions, production deploys, package publishes).
- When repeating a failing code fix or command, use `antwire_feedback_check` (`FeedbackCatchGuard`) instead of looping blindly; on `EutState.HOLD`, change strategy or escalate to an orthogonal verifier/human.
- When integrating `antwire` into multi-process systems, use `AntBus.production(...)`, keep `RootAuthority` keys off worker nodes, isolate untrusted code execution from signing keys, and verify exported audit traces with `antwire verify --pubkey <hex> --expected-head <sha256>`.
