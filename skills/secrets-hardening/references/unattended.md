# Machines with nobody at the screen

A consent-gated store cannot serve a scheduled job, a CI runner or a home server: there is no
one to approve, so every read fails — by design. Do not weaken the gate to make it work (no
reuse windows, no "trusted" callers, no copy of the key without the UI policy). Give the
unattended machine **its own credentials**, chosen so that losing them costs little.

## Rules

1. **One credential per job**, never the developer's keys. Name it after the job, so a leak or
   a revocation points at one thing.
2. **Least privilege at the provider.** Scope each token to the one API, repo, bucket or
   endpoint the job uses; read-only where the job only reads.
3. **Limits at the provider.** Spending caps, rate limits, IP allowlists, expiry dates —
   whatever the provider offers. These are the only controls that still hold after a leak.
4. **A separate OS user per job (or per job family)** that owns the token file and runs the
   job; the agent and your interactive account never run as that user.
   - Linux/macOS: file mode `600`, owned by the job user, in a `700` directory; systemd
     `LoadCredential=` or a launchd job running as that user.
   - Windows: a dedicated local account, the token file ACL'd to that account only, the
     scheduled task running as it.
5. **Short-lived over long-lived.** Prefer OIDC / workload identity, `az acr login`-style
   short tokens, or a token the job mints from a narrower parent, over a static key.
6. **The agent does not operate on that machine as that user.** If an agent session runs on
   the server, it runs as a user that cannot read the job's files.
7. **Runbook entry for each:** where it is minted, what it can do, its limits, where it lives,
   how to rotate it, and how to tell it stopped working (a job that fails silently on an
   expired token is the usual failure).

## What this does not cover

A machine where a person sometimes sits and jobs run the rest of the time: keep the gated
store for the person, and give the jobs rule 1–7 credentials. The two never share a key.
