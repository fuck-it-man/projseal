<div align="center">

# 🔐 projseal

### Sealed secrets for every project

A desktop secret vault that encrypts the sensitive files sitting in your working
directories, shreds the plaintext off disk, and hands it back only while your build
runs — then locks up behind you, even if the app crashes.

![version](https://img.shields.io/badge/version-0.3.0-7C3AED)
![license](https://img.shields.io/badge/license-MIT-0EA5E9)
![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust&logoColor=white)
![tests](https://img.shields.io/badge/tests-56%20passing-brightgreen)

</div>

---

## 💡 Why

Your `.env` files, private keys and tokens live in the clear: on disk, in time-machine
snapshots, in backups, one `git add -A` away from a permanent history entry. projseal
closes that gap **without changing how you work** — your files are sealed at rest, and
your build still sees them exactly where it expects them.

---

## ✨ Features

**Scanner**
- 🔍 Walks the project and flags `.env*`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`,
  `*.p12`, `kubeconfig`, `credentials.json`, `.npmrc`, `*secret*`, `*token*`, `*password*`
  and more — matching both full paths and basenames, case-insensitively on Windows
- ➕ Per-project custom globs **and** regexes, validated so they can never escape the project root
- 🚫 Skips `.git`, `node_modules`, `target`, `venv`, `dist`, … (max depth 32) so scans stay instant
- 🧯 Scanning is pure discovery — it never encrypts or deletes anything on its own

**Crypto**
- 🔐 Four AEAD ciphers, chosen once and recorded per blob — old files keep opening with
  the algorithm they were sealed with
- 🧂 Argon2id key derivation with three named strength tiers
- 🧠 BLAKE3 content hashing: identical bytes are never re-encrypted, changed files are
  re-sealed, unchanged files are shredded without touching their blob
- 🧪 In-app cipher benchmark that measures *your* machine and recommends from real numbers

**Safety**
- 🛡 **RAII shred guard** — plaintext is re-sealed and shredded on every exit path:
  normal return, `?`, panic, even closing the window
- 🧹 Secure delete overwrites `0x00` → `0xFF` with `fsync` per pass, then truncates and deletes
- 🧭 Path guard: canonicalized, component-aware containment checks — `..\` traversal,
  the project root itself, and sibling tricks like `C:\proj` vs `C:\proj-evil` are all refused
- ❌ Nothing is ever encrypted-and-deleted without an explicit confirmation from you
- 🔑 Master password policy: minimum 10 characters, zxcvbn strength score ≥ 2

**Build integration**
- 🏗 Unlock → run → lock: your build command runs against real plaintext, and the guard
  shreds everything the moment it finishes — or the moment anything goes wrong
- ⚙️ Auto-detects presets from your project files: Cargo, npm, pnpm, Yarn, Python, Go,
  Make, Maven, Gradle, Composer, Docker Compose — or type any command you like
- 📺 Build output streams live into the UI, with an honest lock report
  (*“4 changed files re-sealed, 6 shredded without re-encrypting, took 12 ms”*)

**App**
- 🖥 Native desktop GUI ([iced](https://github.com/iced-rs/iced)), dark theme, first-run
  onboarding wizard
- 🗂 Registry of as many projects as you like, each with its own patterns and build command
- ⬆ Vault format v1 → v2 migrates transparently on unlock; legacy blobs stay readable
- 🔑 Changing the master password re-wraps a single 32-byte key — atomic, instant,
  no file is re-encrypted

---

## 🧬 How your keys are derived

```text
 master password
       │
       ▼
  Argon2id (v0x13, per-vault salt + params)          ── once per unlock ──
       │
       ▼
      KEK ────────── wraps / unwraps ──────────  DEK  (random 32 bytes)
                                                     │
                       BLAKE3 keyed-hash (salt) ─────┤ per file
                                                     ▼
                                          per-file key ──▶ AEAD(file)
```

One Argon2id call per unlock. Sealing a hundred files costs **zero** additional KDF
time, and changing your password re-wraps 32 bytes instead of re-encrypting the vault.

| KDF preset | Parameters | Feel |
|---|---|---|
| ⚡ Interactive | 32 MiB · 3 passes | unlocks instantly, still costly to guess |
| ⚖️ Balanced *(default)* | 64 MiB · 3 passes | the sweet spot |
| 🛡 Maximum | 256 MiB · 4 passes | ~1 s to unlock, brutal to brute-force |

| Cipher | Notes |
|---|---|
| **XChaCha20-Poly1305** *(default)* | 24-byte nonces make random nonces collision-safe |
| **ChaCha20-Poly1305** | the IETF standard, fast in software on every CPU |
| **AES-256-GCM** | classic AES, AES-NI accelerated on modern x86 |
| **AES-256-GCM-SIV** | nonce-misuse resistant — a safety net if randomness ever fails |

All secrets live in `zeroize` wrappers and are wiped from memory when no longer needed.

---

## 🔄 Lifecycle

```mermaid
flowchart LR
    A["🔍 <b>Scan</b><br/>find .env, keys, tokens"] --> B["🧩 <b>Seal</b><br/>encrypt + shred plaintext"]
    B --> C["🧊 <b>At rest</b><br/>.projseal/blobs/*.blob"]
    C --> D["🔓 <b>Unlock</b><br/>decrypt into place<br/><i>guard armed</i>"]
    D --> E["🏗 <b>Build</b><br/>your command, streamed"]
    E --> F["🧷 <b>Lock</b><br/>re-seal changed, shred rest"]
    F --> C
```

1. **Register** the project — creates `<root>/.projseal/project.json`.
2. **Scan** — candidates are classified `New` / `Changed` / `Already sealed`; nothing is touched.
3. **Seal** (after you confirm) — each file is encrypted to a blob, the plaintext is shredded,
   and the index records a BLAKE3 hash of what was sealed.
4. **Unlock** — blobs decrypt back into their original paths; the shred guard is armed.
5. **Build** — your command runs with the secrets in place, output streamed live.
6. **Lock** — changed files are re-sealed, unchanged files are shredded *without* re-encryption
   (their blobs stay byte-identical), and you get an honest report of what happened.

> A crash, a panic or a closed window mid-build runs the exact same lock path —
> the guard is an RAII type, so `Drop` does the shredding.

---

## 🧊 What's on disk

```text
<project>/
├── .projseal/
│   ├── project.json        # index: sealed files, patterns, KDF params, build command
│   └── blobs/
│       └── 9f3c…a1.blob    # header + AEAD ciphertext
├── src/
└── main.rs                 # untouched — normal files stay normal
```

App configuration lives in `%APPDATA%\projseal\` (Windows) or `~/.config/projseal/`
(Linux/macOS), holding `vault.json` (your wrapped vault key) and `projects.json`
(the project registry). Override with the `PROJSEAL_CONFIG_DIR` environment variable.

<details>
<summary><b>Blob format</b> — 93-byte header, authenticated as AEAD associated data</summary>

| Offset | Field | Notes |
|---:|---|---|
| 0 | `magic[8]` | `"PROJSEAL"` |
| 8 | `version` | `2` (v1 blobs still readable) |
| 9 | `cipher` | stable id — never renumbered |
| 10 | `key_mode` | `1` = legacy Argon2id-per-file, `2` = BLAKE3(DEK, salt) |
| 11–16 | KDF params | Argon2 memory/time/lanes (legacy blobs) |
| 17 | `salt[16]` | per-file key salt |
| 33 | `nonce[24]` | per-file AEAD nonce |
| 57 | `plaintext_len` | u32 LE |
| 61 | `content_hash[32]` | BLAKE3 of the plaintext |
| 93 | ciphertext + tag | |

The entire header is passed to the AEAD as associated data: flipping the cipher,
key mode, length or hash in a stored blob breaks authentication.
</details>

---

## 🛡 Security model

**What projseal protects**
- Secrets at rest: stolen laptops, recycled disks, cloud snapshots and backup archives.
- Accidental commits: the plaintext isn't in the working tree to be `git add`ed.
- Blobs are useless without your master password — the vault only ever stores the
  *wrapped* key.

**What it can't protect you from**
- ⚠️ **During a build, plaintext must exist.** The guard shreds it on every exit path,
  including panics, but a live attacker while the project is unlocked wins.
- ⚠️ **Shred is best-effort** on journaled filesystems and SSDs (wear leveling and copy-on-write
  keep old sectors). That's why every sealed file is *also* encrypted — the backup story
  is carried by the cipher, not by overwriting.
- ⚠️ **There is no password recovery.** projseal never sees your master password; forget it
  and the blobs stay shut forever. Store it in a password manager.

---

## 🚀 Getting started

```bash
git clone https://github.com/fuck-it-man/projseal.git
cd projseal
cargo run --release
```

Or install the binary:

```bash
cargo install --path .
projseal
```

First run walks you through onboarding: **welcome → master password → cipher →
first project → build command**. From then on it's scan, seal, build, lock.

Requires a recent stable [Rust toolchain](https://rustup.rs/). The release profile
ships with LTO, stripped symbols and size optimization.

---

## 🧪 Testing

```bash
cargo test
```

**56 tests, all passing** — 54 unit + 2 end-to-end.

The e2e test drives the full lifecycle headlessly inside a temp directory:
register → scan → seal → unlock → build → lock — asserting that plaintext is gone
after sealing, that scanning never deletes, and that unchanged files keep
byte-identical blobs. The unit tests cover the sharp edges: every cipher round-trips
and rejects tampering, wrong keys and short nonces; the shred guard fires even when
the build *panics*; and traversal paths (`..`, sibling prefixes, the root itself)
are refused.

---

## 📁 Repository layout

| Path | Role |
|---|---|
| `src/app.rs` | Application state & update loop — the GUI stays thin, security actions delegate to the library |
| `src/crypto/` | AEAD ciphers, Argon2id KDF, blob format, BLAKE3 hashing, benchmark |
| `src/scanner/` | Glob/regex matcher and the project walker |
| `src/vault/` | Vault config, project index, sessions, legacy migration |
| `src/build_runner/` | The RAII shred guard and build execution |
| `src/storage/` | Secure delete |
| `src/pathguard.rs` | Path-containment checks |
| `src/ui/` | Views: onboarding, dashboard, project detail, settings, unlock |
| `tests/e2e.rs` | Headless end-to-end lifecycle |

---

## 📜 License

MIT
