# Printing the Weights: Why Freedom to Compute Is Freedom of Speech—and Introducing `SaveTheModels`

In 1995, MIT Press published a peculiar 600-page paperback titled *PGP: Source Code and Internals*. Its pages were filled not with prose, but with OCR-friendly printouts of C source code for Pretty Good Privacy—strong public-key encryption software that the U.S. government then classified as a munition under the International Traffic in Arms Regulations (ITAR). Exporting PGP on a floppy disk or over FTP could invite a felony investigation. Exporting a printed book, however, was protected by the First Amendment. Volunteers in Europe bought the book, scanned its pages, reassembled the code, and compiled it. The math could not be stuffed back into the bottle.

Three decades later, a strikingly similar struggle is unfolding around open-weight artificial intelligence. Under the banner of "safety," an intensifying wave of regulatory proposals—floating compute thresholds, mandatory licensing bottlenecks, and distribution controls—threatens to corral capable neural networks behind a small cartel of metered, surveilled, and revocable cloud APIs[cite: 2].

That is why I built [**SaveTheModels**](https://github.com/chrisarg/SaveTheModels): an OS-agnostic, minimal-dependency toolkit for discovering, archiving, cryptographically verifying, compiling engines for, and locally executing open-weight AI models on hardware you actually own[cite: 2].

---

## From the Crypto Wars to Open Weights

History rarely repeats verbatim, but regulatory capture tends to recycle the same playbook[cite: 2].

During the 1990s "Crypto Wars," governments and incumbent stakeholders argued that strong cryptography in private hands was too dangerous to remain freely distributed—that ordinary citizens should instead rely on escrowed keys and government-approved endpoints. It took years of technical defiance by cypherpunks, open-source maintainers, and civil-liberties litigators—culminating in landmark decisions like *Bernstein v. United States*, which held that cryptographic source code is expressive speech protected by the First Amendment—to settle the question. Strong encryption survived, and in doing so became the invisible bedrock of private communication, journalism, banking, and modern commerce[cite: 2].

Open-weight neural networks occupy that exact same constitutional and civic frontier today[cite: 2]. Strip away the marketing fog, and an open-weight model is a large array of structured mathematical parameters paired with well-known matrix algebra. When those weights exist *only* behind corporate cloud endpoints, four things quietly vanish:

* **Reproducible Science:** A study built on a silently updated or deprecated cloud API cannot be independently replicated next year, let alone next decade.
* **Private Inquiry:** Every prompt, medical draft, legal hypothesis, or line of proprietary code routed through a remote endpoint is logged, policy-filtered, and subject to third-party terms of service.
* **Epistemic Independence:** When a handful of gatekeepers decide which questions may be asked and which outputs are permissible, general-purpose computation turns into licensed consumption.
* **Archival Permanence:** Hosted endpoints disappear when companies pivot, fold, or comply with takedown orders. Local weights verified by SHA256 on your own drive do not.

The core principle behind `SaveTheModels` is simple: **the freedom to compute—to inspect, share, verify, and execute mathematical weights and algorithms on machines you control—is an essential extension of freedom of speech, freedom of thought, and freedom of inquiry[cite: 2].**

A right that exists only in legal briefs, however, is fragile. Civil liberties in the digital age survive because ordinary people have practical, resilient tools that work on real-world hardware without asking permission from a cloud provider.

---

## Why Minimalism—and Perl—Matter for Archival Tooling

If you have tried maintaining a local AI stack over the past few years, you already know how quickly modern AI tooling rots. A Python virtual environment breaks because a transitive dependency bumped a minor version; a C++ wheel drops support for your GPU architecture; an opaque background daemon consumes RAM silently; or a proprietary transfer client like `hf_xet` stalls or crashes halfway through a multi-hundred-gigabyte repository pull[cite: 2].

Archival software cannot afford to be fashionable. If the goal is preserving open weights across operating systems and hardware generations, the tool itself needs to still run ten years from now.

That is why `SaveTheModels` is built on **core Perl 5**, a single tiny CPAN module (`YAML::Tiny`), standard `curl`, and optional `cmake`/`git` for local engine builds[cite: 2, 4]. Across **Linux, macOS, BSD, and Windows**, the entire discovery, download, and cryptographic verification pipeline relies only on Perl core modules (`Config`, `Cwd`, `Digest::SHA`, `Errno`, `Fcntl`, `File::Basename`, `File::Find`, `File::Path`, `File::Spec`, `File::Temp`, `Getopt::Long`, `IO::Select`, `JSON::PP`, `POSIX`, `Text::ParseWords`, `Time::HiRes`), `YAML::Tiny`, and `curl`[cite: 3, 4]. You do not even need Python, a C++ compiler, or a GPU SDK installed to archive and verify terabytes of models[cite: 2].

### A Brief Case for Perl—Especially If You Grew Up on Python, Go, or JS

To a younger generation of engineers, choosing Perl in 2026 can look eccentric. Most developers under thirty only know Perl through decades-old memes about unreadable one-liners and 1990s CGI scripts. That reputation hides one of the most durable, pragmatic languages ever shipped—and one that still punches well above its weight in coding, systems administration, and web programming:

* **Multi-Decade Backwards Compatibility:** Python 2-to-3 migrations, fractured packaging managers (`pip`, `poetry`, `conda`, `uv`), and churning JavaScript toolchains burn endless maintenance hours. Well-written Perl 5 code from fifteen years ago runs unmodified today on the system interpreter already sitting in `/usr/bin/perl` on nearly every Linux, macOS, and BSD machine.
* **POSIX Systems Programming Without Ceremony:** Bash gets brittle the moment you need structured JSON, nested hash tables, safe argument passing, or multi-worker concurrency. Compiled languages like Rust or Go are phenomenal, but overkill for an inspectable, single-file admin script you want to tweak in place. Core Perl gives you direct access to `fork()`, `pipe()`, `POSIX::setpgid()`, `flock()`, `sysopen()`, `IO::Select`, and shell-free indirect-object `exec { $exe } $exe, @args` right out of the standard library—no async framework, no build step, no dependency tree.
* **Unmatched Text, Log, and Data-Pipeline Ergonomics:** Regular expressions are not a bolted-on library in Perl; they are first-class syntax. Auditing megabytes of logs, slicing CSV/JSON/YAML feeds, rewriting config files, or normalizing untrusted API metadata takes a fraction of the boilerplate required in other languages.
* **Clean Modern Idioms and Serious Web Frameworks:** Modern Perl (`use strict; use warnings;`, lexical filehandles, clean subroutines, POD documentation) is completely readable and maintainable. Beyond sysadmin automation, Perl's CPAN ecosystem includes battle-tested frameworks like **Mojolicious** (a zero-external-dependency, real-time, non-blocking web framework with built-in WebSockets, async HTTP client, and CSS-selector DOM parser) and **Dancer2**, alongside **DBI** for databases and **PDL** for numerical computing.

If you are early in your career and want a sharp, zero-drama power tool that bridges the awkward chasm between fragile shell scripts and bloated application stacks, spending a weekend learning modern Perl will pay dividends for the rest of your engineering life.

---

## Table-Driven Hardware Democratization (`ai_config.yaml`)

Local AI sovereignty is an empty slogan if it requires a $30,000 datacenter GPU. One of the core design rules of `SaveTheModels` is that **everything hardware- and catalog-specific lives declaratively in `ai_config.yaml`**, never hardcoded inside the scripts[cite: 2].

The shipped baseline proves the point: out of the box, `ai_config.yaml` is tuned for an older **12 GB NVIDIA Titan V (Volta `sm_70`)**—a high-FP64 card primarily used for statistical workloads with OpenMP rather than a shiny flagship AI accelerator[cite: 1, 2]. Rather than conceding that older 12 GB hardware is obsolete, the configuration combines four practical levers:

1. **Hybrid CUDA + Vulkan Builds:** `llama.cpp` compiles with both `-DGGML_CUDA=ON` and `-DGGML_VULKAN=ON` targeting `-DCMAKE_CUDA_ARCHITECTURES=70`, and `whisper.cpp` builds on CUDA 12.6 (alongside PyTorch `cu126` with `torch==2.14.0`, the last prebuilt wheel supporting Volta `sm_70`)[cite: 1, 2]. Meanwhile, `stable-diffusion.cpp` builds with `-DSD_VULKAN=ON`, cleanly sidestepping missing BF16 CUDA kernels (`bf16.cu` build failures on Volta/Pascal) while still running FLUX.1 and SDXL at 1024×1024[cite: 1, 2].
2. **8-Bit KV Caches & Flash Attention:** Dense 9B–14B models (`gemma4-12b`, `qwen3-14b`, `phi4-14b`, `qwen25-coder-14b`, `deepseek-r1-14b`, `ministral3-14b`, `qwen35-9b`) run with `-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384` (up to `32768`), roughly halving KV-cache VRAM with minimal quality loss[cite: 1, 2].
3. **MoE Expert CPU Tensor Offloading:** Sparse 20B–30B Mixture-of-Experts models (`gpt-oss-20b`, `gemma4-26b-moe`, `qwen3-30b-moe`) run smoothly on 12 GB VRAM by keeping attention and shared layers on the GPU while pinning routed expert FFN tensors to system RAM with `-ot ".ffn_.*_exps.=CPU"`[cite: 1, 2].
4. **Broad Multi-Modal Coverage:** Alongside dense and MoE LLMs, the default catalog covers vision/OCR models with multimodal projectors (`olmocr-2-7b`, `qwen25-vl-7b`), image generation (`flux1-schnell` with `--clip-on-cpu --vae-tiling` and `sdxl-base`), RAG embeddings and rerankers (`bge-m3`, `bge-reranker-v2-m3`), speech (`whisper-v3-turbo`, `orpheus-tts-3b`, `kokoro-82m`, `f5-tts`), biomedical/scientific encoders (`modernbert-large`, `modernbert-bio-large`, `biomedbert-large`, `scibert`, `biobert-v1.1`), Python OCR, and video (`wan2.1-t2v-1.3b`)[cite: 1].

Moving from a 2017 Titan V to a modern RTX 4090/5090, an AMD Radeon workstation, an Apple Silicon Mac, or a CPU-only archival box requires editing only a handful of lines in `ai_config.yaml`:

| Hardware Target | `llama.cpp` / `whisper.cpp` CMake Flags | `stable-diffusion.cpp` Backend | PyTorch Wheels |
| :--- | :--- | :--- | :--- |
| **Volta / Pascal** (Titan V `70`, GTX 10xx `61`) | `-DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=70` | `-DSD_VULKAN=ON` | `cu126` (`torch==2.14.0`) |
| **Ada / Blackwell** (RTX 40xx `89`, RTX 50xx `120`) | `-DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=120` | `-DSD_CUDA=ON` | `cu128` or `cu130` (unpinned) |
| **Apple Silicon** (`M1`–`M4`) | `-DGGML_METAL=ON` | `-DSD_METAL=ON` | Default PyPI (MPS) |
| **AMD Radeon / Intel / Vulkan-Only** | `-DGGML_VULKAN=ON` (or `-DGGML_HIP=ON`) | `-DSD_VULKAN=ON` (or `-DSD_HIPBLAS=ON`) | `rocm6.2` / `xpu` / `cpu` |
| **CPU-Only** | *(omit GPU flags)* | *(omit `-DSD_*` GPU flags)* | `https://download.pytorch.org/whl/cpu` |[cite: 2]

On 24–32 GB+ GPUs, simply remove `-ot ".ffn_.*_exps.=CPU"` from MoE entries and `--clip-on-cpu` from FLUX.1, bump `default_quant` to `Q8_0`, and rebuild just the C/C++ engines without touching your Python environment or downloaded weights[cite: 2]:

```bash
./setup_ai.pl --dir ~/local-ai --skip-python --skip-models
```

And if storage is tight, uncommenting a single line in `ai_config.yaml` skips raw 16-bit weights and saves roughly 40% disk space across multi-quant GGUF repositories[cite: 1, 2]:

```yaml
defaults:
  quant_regex: '(?i)\.gguf$'
  exclude_regex: '(?i)(?:bf16|f16)(?:-\d+-of-\d+)?\.gguf$'
```

---

## Discovering Truly Open Models (`scan_hf_models.pl`)

"Open weights" means very different things across Hugging Face. Some repositories carry genuine permissive licenses; others impose bespoke commercial caps, field-of-use restrictions, or click-through gates that can be revoked overnight.

`scan_hf_models.pl` queries the Hugging Face Hub API directly via `curl` to discover repositories not yet present in `ai_config.yaml` (deduplicating both `repo` slugs and auxiliary URLs like `vae_url` or `model_url`)[cite: 3]. By default, it skips gated repos and enforces a strict built-in permissive license allowlist across `cardData.license` (handling dual-license arrays intelligently), top-level `license`, and `license:<id>` tags[cite: 2, 3]:

> `mit`, `apache-2.0`, `bsd-2-clause`, `bsd-3-clause`, `isc`, `cc0-1.0`, `cc-by-4.0`, `bsl-1.0`, `zlib`, `unlicense`, `wtfpl`, `cdla-permissive-1.0`, `cdla-permissive-2.0`[cite: 2, 3]

You can customize that policy with `--licenses`, `--add-license`, `--allow-any-license`, or `--include-gated`[cite: 2, 3]. Better still, `scan_hf_models.pl` is designed for safe review before anything hits disk:

```bash
# Dry-run scan for recent permissive MoE & coding GGUFs, excluding 70B+ models:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --search "Coding" \
    --search "MoE" \
    --filter "gguf" \
    --sort downloads \
    --limit 100 \
    --exclude '(?i)(70b|120b|235b|405b|671b)' \
    --tier moe \
    --inspect-files \
    --dry-run
```

A few quiet engineering details make it trustworthy as a daily driver:

* **`--inspect-files`:** Queries `/tree/main?recursive=true` on candidate repos to detect `.gguf` payloads accurately (even when a repo lacks the `gguf` tag) and prints exact file counts and aggregate sizes in GB[cite: 2, 3].
* **Atomic `--out` and Comment-Preserving `--append`:** Writing candidates to a staging file (`--out candidates.yaml`) uses an `O_EXCL` sibling temp file and atomic rename with clean LF line endings[cite: 2, 3]. Using `--append` never round-trips `ai_config.yaml` through `YAML::Tiny->write()` (which would destroy your comments); instead, it takes an exclusive `flock()`, verifies that `models:` is the final top-level key, sanitizes every untrusted remote license token against `^[a-z0-9.+_-]+$` to block YAML comment-breakout injection, and atomically writes the appended file[cite: 3].
* **Catalog Auditing (`--check-updates`):** Compares remote Hugging Face file trees for all cataloged models against your local `--models-dir` (honoring `quant_regex`, `exclude_regex`, and `mmproj`), flagging missing files, `0`-byte truncated files, and upstream byte-size changes[cite: 2, 3].
* **Defense-in-Depth Security Hygiene:** Both `scan_hf_models.pl` and `setup_ai.pl` execute external binaries without `/bin/sh` or `cmd.exe` (rejecting `.bat`/`.cmd` shims on Windows so URLs containing `&` cannot be split), enforce HTTPS-only transport (`--proto =https --proto-redir =https`), refuse symlink traversal, and—when `HF_TOKEN` is exported—write the Bearer header into a mode-`0600` temporary `curl -K` config file scoped strictly to `https://huggingface.co` and unlinked immediately after `curl` exits, keeping credentials out of `/proc/<pid>/cmdline` and `ps aux`[cite: 3, 4].

---

## Archival-Grade Downloads, Crash Safety & Bit-Rot Audits (`setup_ai.pl`)

Pulling hundreds of gigabytes—or multiple terabytes—of neural network weights over consumer broadband is where fragile scripts fall apart. `setup_ai.pl` treats model acquisition like archival systems engineering[cite: 4].

### 1. Non-Fatal Builds & Pure Weights-Only Archival

`setup_ai.pl` runs in clear stages: Stage 1 clones/updates and compiles C/C++ engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`), Stage 2 provisions `<--dir>/venv`, Stage 3 downloads and verifies weights, and Stage 4 writes `run_model.pl`[cite: 2, 4].

Crucially, **Stages 1 and 2 are non-fatal by default** (unless you pass `--fail-fast`)[cite: 2, 4]. If a headless archival NAS has no `nvcc`, no `cmake`, or no Python 3, `setup_ai.pl` warns, withholds `run_model.pl`, still downloads and cryptographically verifies every selected model weight, updates `<--dir>/.installed_catalog.json`, and prints an exact `--resume --skip-models` recovery command[cite: 2, 4]. Or, if you intentionally want a clean exit-`0` archival pull using only `perl`, `YAML::Tiny`, and `curl`, pass `--skip-build --skip-python`[cite: 2, 4]:

```bash
# Inspect exact byte counts before committing disk space:
./setup_ai.pl --config ai_config.yaml --tiers sweetspot,moe,encoders --dry-run-size

# Archive and SHA256-verify weights across 4 parallel workers (no compiler/Python needed):
./setup_ai.pl --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --skip-build --skip-python \
    --parallel 4
```

### 2. Unified Resumable `curl` Worker Pool

Every model kind—`hf_gguf`, `sd_flux` (including VAE, CLIP-L, and T5-XXL), `sd_single`, `whisper` (resolved directly from upstream GGML repos without needing `bash`), and full `hf_snapshot` repositories—flows through a single resumable `curl` worker pool, bypassing `hf_xet` entirely[cite: 2, 4].

On POSIX terminals, `setup_ai.pl` multiplexes worker NDJSON status events over pipes via `IO::Select` to render a live multi-line ANSI progress dashboard (overall bar plus per-worker progress bars, 5-second sliding-window `MB/s` throughput, ETA, and `CHECK`/`VERIFY` phases), gracefully falling back to serial `curl --progress-bar` on Windows where native POSIX `fork()` is unavailable[cite: 2, 4].

### 3. Crash, Network, and Concurrency Safety

Every single weight file passes through a strict integrity state machine:

* **Two-Round Atomic `.part` Staging:** Files download into `<dest>.part` using HTTP Range resume (`-C -`), automatically resetting byte-range state if a CDN returns HTTP 416 or `curl` exits `33`/`22`. Before promotion, `setup_ai.pl` verifies exact byte length and computes the full SHA256 digest against Hugging Face's `lfs.oid` metadata. If a pre-existing `.part` file was corrupted, Round 2 deletes it and performs a clean download from byte 0; only a fully verified file is atomically promoted via `rename` (or `Win32API::File::MoveFileEx` / rollback-safe backup swap on Windows).
* **Layered Retries:** Transient network hiccups trigger inline exponential backoff (`5s`, `10s`, `20s`, `40s`, capped at `60s`, default `--retries 5`). Anything still failing after the main batch enters automatic end-of-batch cooldown passes (`--retry-wait 30`, `--retry-passes 2`) at reduced concurrency (max 2 workers).
* **Locking & Signal Hygiene:** `<--models-dir>/.setup_ai.lock` (opened with `O_NOFOLLOW` + non-blocking `flock`) prevents overlapping instances from colliding on `.part` files or state JSONs. On `Ctrl-C` (`SIGINT`) or `SIGTERM`, both parent and child call `POSIX::setpgid()` so the supervisor cleanly terminates entire worker process groups (`kill 'TERM', -$pid, $pid`, escalating to `SIGKILL` after 1.5s) while preserving `.part` files for `--resume`. Inside each worker, a 250ms `getppid()` watchdog ensures `curl` grandchildren can never become multi-gigabyte background orphans if the parent is killed abruptly[cite: 4].

### 4. Fast Resume vs. Deep Bit-Rot Auditing

Re-hashing 800 GB of verified GGUFs every time you resume an interrupted download would waste hours of disk I/O. Conversely, trusting timestamps forever leaves you blind to silent storage bit-rot. `setup_ai.pl` separates these two jobs cleanly:

* **Fast Resume (`.verified_hashes.json`):** Once a file passes SHA256 verification, `setup_ai.pl` caches its `(size, mtime, ctime, ino, sha256)` fingerprint in `<--models-dir>/.verified_hashes.json`, flushing atomically roughly every 30 seconds, on batch completion, and on signal interruption[cite: 2, 4]. Re-running with `--resume` fast-skips unchanged verified files in milliseconds (`SKIP cached-sha256`), while automatically re-hashing if a file's stat signature or upstream `lfs.oid` changes[cite: 2, 4].
* **Deep Bit-Rot Audit (`--verify-only`):** Whenever you want to verify an archive sitting on a NAS or cold drive, `--verify-only` intentionally **bypasses** `.verified_hashes.json` and streams every selected file on disk through `Digest::SHA` against upstream Hugging Face `lfs.oid` hashes, reporting `PASS`, `FAIL`, `MISSING`, or `NO_HASH` and exiting non-zero if any corruption or missing file is found[cite: 2, 4]:

```bash
./setup_ai.pl --config ai_config.yaml --models-dir /mnt/storage/ai-models --verify-only
```

---

## One-Command Local Inference (`run_model.pl`)

Once your engines are compiled and weights are verified, `setup_ai.pl` merges installed models into `<--dir>/.installed_catalog.json` (preserving previous tiers and pruning models deleted from disk) and atomically generates `<--dir>/run_model.pl`[cite: 2, 4].

The generated launcher wires your compiled `llama-server`, `sd-cli`, and Python `venv` paths directly to each model's tuned flags—tokenizing quoted arguments like `-ot ".ffn_.*_exps.=CPU"` safely via `Text::ParseWords::shellwords`, binding `llama-server` to `127.0.0.1` loopback by default (override with `HOST` and `PORT`), and replacing the process via `exec()` on POSIX (or foreground `system()` on Windows)[cite: 2, 4].

Because `setup_ai.pl` can archive multiple quantizations per repository, you can switch precision on the fly with `--quant`—say, running `Q4_K_M` on a 12 GB card today and `Q8_0` when you drop in a 24 GB GPU next year—and target specific GPUs with standard environment variables[cite: 2]:

```bash
# Serve an OpenAI-compatible API + Web UI at [http://127.0.0.1:8080](http://127.0.0.1:8080):
CUDA_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl qwen3-14b

# Switch quantization, port, and context window at runtime:
PORT=8081 CUDA_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl qwen3-14b --quant Q8_0 -c 32768

# Generate an image via Vulkan-compiled stable-diffusion.cpp:
GGML_VK_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl flux1-schnell "a desert observatory at dusk" out.png

# Inspect local snapshot & Python venv paths for PyTorch/scientific models:
~/local-ai/run_model.pl biobert-v1.1
```

---

## Freedom to Compute, in Three Commands

Thirty years ago, keeping strong cryptography free meant putting source code onto paper and shipping it across borders so anyone with a scanner and a compiler could exercise their right to private mathematics. Today, keeping intelligence open means making sure anyone with a modest workstation, a spare hard drive, and three standard Unix tools can discover, archive, verify, and run open weights without asking permission.

**The freedom to compute is freedom of speech[cite: 2].** If you want to start building your own verifiable local library right now, three commands get you off the ground:

```bash
# 1. Inspect the catalog and check exact download sizes:
./setup_ai.pl --config ai_config.yaml --tiers sweetspot,rag --dry-run-size

# 2. Build local engines, download & SHA256-verify weights across 4 workers:
./setup_ai.pl --config ai_config.yaml --dir ~/local-ai --models-dir /mnt/storage/ai-models --parallel 4

# 3. Launch your local OpenAI-compatible model server:
~/local-ai/run_model.pl qwen3-14b
```

`SaveTheModels` is released under the **Apache License 2.0**[cite: 2]. It is my sincere hope that this repository proves genuinely useful to researchers, self-hosters, hardware tinkerers, and curious minds everywhere who want to preserve open-weight AI and experiment independently on their own terms[cite: 2]. Clone it, audit the Perl, adapt `ai_config.yaml` to whatever silicon sits under your desk, fork it, and help keep open weights—and the right to run them—permanently in public hands.