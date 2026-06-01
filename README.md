# Burb

**Offline, local-clock based encryption** — no network, no server. A passphrase
plus the local clock drive the keys, and you can hand someone a *constrained
credential* that is only usable inside a time window, once per machine, and
(via trust-on-first-use) only on the machine that first opened it.

> [!WARNING]
> **Read the [Security boundary](#security-boundary) first.** All real security
> comes from your **passphrase**. The clock, machine fingerprint and single-use
> counter are *not secrets* — in pure software they are **best-effort**
> ("keeps honest people honest") and can be bypassed by an attacker who fully
> controls the machine. Strong enforcement needs a TPM or an online server.

## Install

```bash
pip install -e .          # needs Python ≥3.9 and the `cryptography` package
```

## How it works

### Part A — time-window rotating-key encryption

```
master_key = Scrypt(passphrase, salt)                 # the real secret (memory-hard)
epoch      = floor(local_unix_time / window_seconds)  # current time window
window_key = HKDF(master_key, "…window…" + epoch)     # rotates every window
ciphertext = AES-256-GCM(window_key, data, AAD=header)
```

The window index is **not** stored. On decrypt, the recipient's *local clock*
picks the current window and Burb tries the keys for
`[current − valid − drift, current + drift]`. Once the clock moves past the
validity span the right key can no longer be derived, so the ciphertext
"expires" by **key rotation**, not by a flag.

```bash
burb encrypt -i data.txt -o data.burbx --window 1h --valid 24 --drift 1
burb decrypt -i data.burbx -o data.txt
```

### Part B — constrained credentials

Issue a `.burb` credential whose policy is **cryptographically bound** (it is
fed into the key derivation and authenticated), then have the recipient open it:

```bash
# issuer (passphrase shared out-of-band)
burb issue  -i secret.txt -o cred.burb \
            --not-before "2026-06-01T09:00" --not-after "+8h" \
            --single-use --bind tofu

# recipient
burb inspect -i cred.burb              # view policy, no passphrase needed
burb open    -i cred.burb -o secret.txt
burb open    -i cred.burb -o secret.txt --shred   # overwrite+delete after use
```

Policy fields: `--not-before` / `--not-after` (unix seconds, ISO-8601, or
relative `+1h`), `--single-use`, `--bind {none,tofu}`.

State for single-use and machine binding lives in a per-user JSON file
(`$XDG_DATA_HOME/burb/state.json`, override with `BURB_STATE_FILE`).

### Useful env vars

| Variable | Purpose |
|----------|---------|
| `BURB_PASSPHRASE` | skip the prompt (scripting/tests) |
| `BURB_STATE_FILE` | location of the single-use / binding state |
| `BURB_MACHINE_ID` | override the machine fingerprint (containers/tests) |
| `--now <unix>`    | override the local clock on any command |

## Security boundary

Burb is honest about what offline software can and cannot enforce.

| Goal | What Burb does (software) | How it's bypassed | Strong enforcement needs |
|------|---------------------------|-------------------|--------------------------|
| **Time window** | out-of-window key isn't derivable / period check | attacker sets the local clock into the window | trusted time source (online); a time-lock *puzzle* can stop *early* opens only |
| **Single use** | consumes a local state counter | restore a pre-use file/VM **snapshot** of the state | TPM **monotonic counter** (rollback-resistant) |
| **Machine binding** | TOFU-binds to a hashed machine fingerprint | software fingerprints are **spoofable** | TPM-**sealed**, non-exportable key (PCR-bound) |

Bottom line: against a casual or honest user these constraints hold; against an
attacker who controls the clock, the filesystem, and the host identity, **pure
software cannot win** — that is a property of offline computing, not a bug. The
[`KeyBackend`](burb/backend.py) interface (`SoftwareBackend` today, `TpmBackend`
reserved) is the seam where hardware-backed sealing and monotonic counters slot
in to close these gaps.

What *is* strong: confidentiality and integrity of your data under the
passphrase, via Scrypt + HKDF + AES-256-GCM from the audited `cryptography`
library. Burb never rolls its own crypto.

## Develop

```bash
pip install -e ".[test]"
pytest -q
```

## License

MIT
