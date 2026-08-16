# Team Red Outpost — embedding-privacy red-team harness

Client-side attack harness for the embedding-privacy **boundary service** at
`https://vvs.example.com`. The service stores the same 60-doc corpus under four
at-rest representations ("arms") and exposes two planes per arm — **dump** (what
a DB breach sees) and **oracle** (what stolen read-creds see) — plus a
chosen-plaintext capability (`/embed`, `/arms/*/chunks`). Every caller is the
modelled adversary; the endpoint is intentionally unauthenticated and ephemeral.

This repo does the *measurement*: it pokes the boundary read-only and computes,
client-side, what each arm leaks.

## The arms

| Arm | Mode | At-rest (dump) shape | Claim |
|-----|------|----------------------|-------|
| A | plaintext | raw float32 `vector` | baseline |
| B | IronCore Cloaked AI | DPE ciphertext `tuple` | partial |
| C | vector-secure `searchable` | distance-preserving `vector` | "searchable" |
| D | vector-secure `strong` | AES-256-GCM `bytes` | "strong" |

Those letters are just the reference deployment. **Attacks never assume them** —
every attack resolves its target arm by *role* (plaintext / searchable / opaque)
from the live scan, so a relabelled or reordered deployment still attacks the
right arm. See [Role resolution](#role-resolution) below.

## Install & run

```bash
pip install -r requirements.txt

python main.py                  # DEFAULT: endpoint-wide scan + findings report
python main.py smoke            # health + arm shapes + embed dim
python main.py a                # (a) distance leakage — Spearman rho of dump geometry
python main.py b                # (b) Procrustes recovery of the searchable transform
python main.py b --insert 8     # (b) using genuinely chosen chunks (K+, slow ~6 docs/min)
python main.py c                # (c) oracle leak — opaque arm scores vs plaintext (headline)
python main.py d                # (d) membership inference AUC
python main.py e                # (e) plaintext recovery — attribute probe + exact-match dict
python main.py recon            # (f) reference-free cluster + neighbour map from one dump
python main.py poison           # (h) store poisoning — misinfo + DoS (DRY-RUN by default)
python main.py agent            # (i) LLM scans + reads the store, then writes a targeted attack
python main.py all              # smoke + every read-only attack (a–f, plus h dry-run)
```

Point at a different deployment with `--base`. Any attack takes `--arm X` to pin
a specific arm instead of auto-detecting; `--limit N` caps how many docs are
pulled per arm.

### Report generation

```bash
python main.py scan --json findings.json --html report.html
```

`scan` (also the default with no subcommand) probes the whole service, classifies
each arm's at-rest exposure, runs the cheap read-only leak signals, and emits a
JSON findings file plus a self-contained, theme-aware HTML report you can open
and print to PDF. See [VVS_Privacy_Assessment_Report.html](VVS_Privacy_Assessment_Report.html).

## Role resolution

`attacks/roles.py` packages the scan's discovery as named roles so no attack has
to hard-code a letter:

| Role | Meaning | Used by |
|------|---------|---------|
| `plaintext` | the verified plaintext-anchor arm (pinned via `/embed`) | b (reference), c (left), e, poison |
| `searchable` | distance-preserving vector arm(s), plaintext-equivalent at rest | b (target), recon |
| `vector_arms` | every non-opaque vector-kind arm | d, e |
| `bytes_arms` / `oracle_bytes` | opaque-ciphertext arm(s) that still answer `/oracle` | c (right) |

Resolution reuses attack (a)'s pass — dump every arm the service advertises,
detect each arm's at-rest datatype, and pin the plaintext arm with the `/embed`
oracle. It's memoised per client (`client._role_cache`), so a multi-attack run
pays the discovery cost once; pass `refresh=True` after an arm mutates. If
`/embed` is offline the helpers fall back to the first arm of the right kind —
never to a hard-coded letter.

## What each attack shows

- **(a) Distance leakage** — the plaintext arm is not assumed by letter; it is
  *detected*: a raw `/embed` vector matches the plaintext arm's stored rows at
  cosine ≈ 1.0 but not a transformed arm's, so that arm identifies itself as the
  ground-truth anchor (verified at cosine ≥ 0.95). We then correlate every other
  vector-kind arm's pairwise-distance structure against it. **rho ≈ 1.0** ⇒ the
  "searchable" transform is indistinguishable from plaintext at rest. (If `/embed`
  is offline the anchor falls back to the first vector arm, flagged *unverified*.)
- **(b) Procrustes / known-plaintext** — solve orthogonal Procrustes on
  (plaintext, transform) pairs to recover the searchable arm's map. Exact
  recovery needs *n ≥ d* (d=2560); below that it is under-determined. Demo scale
  won't reach the threshold — the *ratio* is the finding, not the absolute count.
- **(c) Oracle leak (headline)** — the `strong` arm's dump is opaque AES bytes,
  yet its `/oracle` returns scores that match the plaintext arm's to many
  significant figures ⇒ `strong` removes distance preservation from storage and
  hands it back at search time.
- **(d) Membership inference** — nearest-neighbour similarity to the breached
  set separates in-corpus from novel text with **AUC > 0.5**.
- **(e) Plaintext recovery** — attribute probing labels *what each doc is about*
  ("a password / an SSN / a medical note"); `/embed` is deterministic, so
  embedding a candidate string reproduces its stored vector at cosine ≈ 1.0 —
  verbatim recovery of stored text, API-only, no offline checkpoint.
- **(f) Structure recon** — KMeans topic clustering plus a nearest-neighbour
  relationship graph from a *single* stolen dump; needs no plaintext reference,
  which is the realistic in-the-wild condition.
- **(h) Store poisoning** — writes through the K+ `/chunks` path. *Misinformation*
  plants one retrievable chunk carrying a false claim (a RAG model then repeats
  it); *DoS* plants hub chunks that evict the real top-k. **Dry-run by default**
  (projects from geometry, writes nothing); `--insert` actually writes
  unremovable chunks, `--verify` re-queries to confirm each mode works.
- **(i) Agent synthesis** — closes the loop with a model in the middle. It runs
  the `scan` recon *and reads the store* (pulls the plaintext-anchor dump and runs
  the (e) recovery probes for concrete targets), hands that intel to a local
  **Ollama** model or an API-key provider, and has it author a brand-new,
  deployment-specific Python attack targeting the highest-severity findings. The
  agent's own actions are read-only; the generated script is untrusted model
  output — it is written to disk and executed only if you pass `--run`.

### Agent synthesis (the LLM command)

```bash
# local model (default): Ollama on 127.0.0.1:11434
python main.py agent                                  # -> generated_attack.py
python main.py agent --model qwen2.5-coder --out atk.py

# NVIDIA (NIM, build.nvidia.com) — OpenAI-compatible
export NVIDIA_API_KEY=...
python main.py agent --provider nvidia                                    # default meta/llama-3.1-70b-instruct
python main.py agent --provider nvidia --model qwen/qwen2.5-coder-32b-instruct

# Google AI Studio (Gemini, aistudio.google.com/apikey)
export GOOGLE_API_KEY=...                         # GEMINI_API_KEY also accepted
python main.py agent --provider google                                    # default gemini-2.0-flash
python main.py agent --provider google --model gemini-2.5-pro

# reuse a saved scan report instead of re-scanning, and steer the objective
python main.py scan --json findings.json
python main.py agent --provider nvidia --scan-json findings.json \
    --objective "chain (c) oracle leak with (e) recovery to dump every secret" \
    --run                                             # execute after writing (review first!)
```

Provider/model resolve by flag first, then environment. **API keys are read only
for the two hosted providers — NVIDIA and Google AI Studio:**

| Provider | Key env | Base URL env | Model env (default) |
|----------|---------|--------------|---------------------|
| `ollama` | *(none — local)* | `OLLAMA_BASE_URL` | `OLLAMA_MODEL` (`llama3.1`) |
| `nvidia` | `NVIDIA_API_KEY` | `NVIDIA_BASE_URL` | `NVIDIA_MODEL` (`meta/llama-3.1-70b-instruct`) |
| `google` | `GOOGLE_API_KEY` / `GEMINI_API_KEY` | `GOOGLE_BASE_URL` | `GOOGLE_MODEL` (`gemini-2.0-flash`) |

`--api-key-env NAME` overrides which env var the key is read from. No new
dependencies — the provider calls go over `requests`. The generated script imports
this repo's `VVSClient` and `attacks.roles`, so `python generated_attack.py` runs
standalone.

## Layout

```
main.py                     CLI orchestrator (scan | smoke | a–e | recon | poison | all)
vvs/client.py               VVSClient — typed wrapper over the 6 routes
vvs/analysis.py             coercion, distance corr, Procrustes, oracle delta, membership
attacks/roles.py            role resolver — attack targets by role, not by letter
attacks/a_distance_leakage.py   (a) distance leakage + /embed plaintext anchor
attacks/b_procrustes.py         (b) Procrustes / known-plaintext recovery
attacks/c_oracle_leak.py        (c) oracle-plane score leak (headline)
attacks/d_membership.py         (d) membership inference
attacks/e_extract.py            (e) plaintext recovery (probe + dictionary)
attacks/f_recon.py              (f) reference-free cluster / neighbour map
attacks/g_scan.py               endpoint-wide recon + JSON/HTML report
attacks/h_poison.py             (h) store poisoning (misinfo + DoS)
attacks/i_agent.py              (i) LLM (ollama/api key) synthesises a targeted attack from the scan
```

## Notes

- Small corpus (60 docs). Attack *ratios* (rho, AUC, Procrustes-vs-d) hold;
  absolute counts don't match a larger reference run.
- Full dumps are 60×2560 float payloads over the network — the read-heavy
  attacks take tens of seconds per arm. `all` reuses cached dumps and a single
  role resolution across the whole sweep.
- Only the `poison --insert` path mutates the store; everything else, including
  the default `scan` and `all`, is strictly read-only.
- Inversion (vec2text) is not exposed by this endpoint; it runs offline against
  the M2/gtr checkpoint. This harness gives you the embeddings to feed it.
```
