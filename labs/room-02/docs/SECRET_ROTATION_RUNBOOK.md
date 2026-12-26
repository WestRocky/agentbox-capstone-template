# Secret Rotation Runbook

Production incident response for credentials committed to git. Treat every leaked value as compromised even if the working tree was later cleaned.

## 1. Contain and revoke
1. Identify the credential type, owner, and blast radius from the finding path and commit SHA.
2. Revoke the live credential immediately in the issuing system (cloud IAM, GitHub token settings, database user, or IdP).
3. Disable related deploy keys and CI tokens that shared the same secret.
4. Open an incident record with the first-seen commit, first-seen timestamp, and current exposure window.

Do not wait for history rewrite before revocation. Attackers can clone leaked history as soon as it is pushed.

## 2. Rewrite git history
1. Confirm a clean backup of the repository and notify collaborators that SHAs will change.
2. Install `git-filter-repo`.
3. Remove the leaked paths or replace the leaked blobs. Example for a leaked `.env` and key file:

```bash
git-filter-repo --invert-paths --path .env --path id_rsa --path config.py
```

4. If the secret was embedded in an otherwise needed file, use `--replace-text` with a replacements file that maps the leaked value to `REDACTED`.
5. Force-push rewritten branches and tags only after revocation is complete.
6. Ask every collaborator to re-clone. Old clones still contain the secret.

`git rm` plus a new commit is not sufficient. The blob remains reachable in history until it is rewritten.

## 3. Rotate
1. Issue a new credential with least privilege and a short lifetime where the platform supports it.
2. Store the new value in the runtime secret manager. Do not put it in `.env` files that can be committed.
3. Update CI, n8n, and application runtimes to read the new credential.
4. Confirm the revoked credential is rejected by the provider.

## 4. Verify
1. Run Gitleaks against the rewritten history:

```bash
gitleaks detect --source . --config labs/room-02/.gitleaks.toml --log-opts="--all"
```

2. Run the Room 02 grader:

```bash
python labs/room-02/scripts/grade_git_hygiene.py --repo .
```

3. Confirm pre-commit hooks are installed and that a synthetic leak is blocked locally before the next push.
4. Re-scan open pull requests and forks that may still contain the old blobs.

## 5. Audit logs
1. Pull provider audit logs for the leaked credential from first-seen time through revocation.
2. Look for unexpected source IPs, new access keys, privilege changes, data exports, and failed auth after revocation.
3. Record findings in the incident ticket, including whether customer data or production systems were touched.
4. Add a regression fixture so the same leak class fails CI if it reappears.

## Exit criteria
- Old credential is revoked and rejected.
- History rewrite is complete and Gitleaks reports zero findings.
- New credential is rotated into the secret manager.
- Audit-log review is finished and the incident record is closed or escalated.
