# Contributing

Keep changes small, deterministic, and fail-closed.

1. Create a focused branch.
2. Add or update tests for every routing or authorization change.
3. Run `npm test`.
4. Verify that no credentials, identities, production paths, quota snapshots, task state, or raw worker output are included.
5. Open a pull request describing the trust-boundary impact.

Routing preferences must never weaken hard authorization, capability, authentication, risk, or reserve gates.
