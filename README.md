# SaveTheModels: Local AI Setup & Model Manager

OS-agnostic, table-driven Perl automation (`setup_ai.pl`), a Hugging Face discovery and audit companion (`scan_hf_models.pl`), and a single YAML catalog (`ai_config.yaml`) to discover permissively licensed models, build C/C++ inference engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`), provision a Python `venv`, download and SHA256-verify model weights, and generate a unified launcher (`run_model.pl`) across **Linux, macOS, BSD, and Windows**.

All hardware targets, compiler flags, Python wheel URLs, and model definitions live in `ai_config.yaml`. You adapt the stack to older or newer GPUs, or expand the catalog with newly discovered Hugging Face repositories, by updating the YAML rather than editing the Perl scripts.

* **`ai_config.yaml`** — Central configuration for CMake GPU targets, Python packages, and model tiers.
* **`scan_hf_models.pl`** — Scans Hugging Face for new, permissively licensed models missing from `ai_config.yaml`, previews candidate YAML entries (`--dry-run`), and checks cataloged repositories for upstream file changes.
* **`setup_ai.pl`** — Compiles inference engines, provisions the Python `venv`, downloads and SHA256-verifies weights, and generates the launcher. Stage 1 (C/C++ builds) and Stage 2 (Python `venv`) are **non-fatal** by default: if build tools or Python are missing or fail, `setup_ai.pl` warns, skips generating `run_model.pl`, and still downloads and verifies model weights.
* **`run_model.pl`** — Auto-generated unified launcher for running installed LLMs, vision/OCR models, image generators, and Python snapshots (generated only when environment setup succeeds or an existing runtime is present).

## Why SaveTheModels Exists

**SaveTheModels** was written to ensure that anyone can reliably discover, download, cryptographically verify, and run open-weight AI models on their own hardware amidst an accelerating wave of regulatory capture aimed at severely restricting public access to open weight Large Language Models (LLMs). History has seen this playbook before: in the 1990s "Crypto Wars," governments and entrenched interests sought to classify open cryptographic software as restricted munitions—an effort ultimately pushed back when courts and civil-liberties advocates established that source code and mathematical algorithms are protected expression. Open model weights and local inference engines occupy that same frontier today: **the freedom to compute—to inspect, share, verify, and execute mathematical weights on machines you control—is freedom of speech and freedom of inquiry.** It is my sincere hope that the code in **SaveTheModels** proves helpful to researchers, builders, and curious minds everywhere who want to preserve open weight LLMs and experiment with local AI on their own terms and  on their own hardware.

---

## 1. Prerequisites

Prerequisites split into two tiers depending on whether you only want to **archive/download and SHA256-verify model weights** or also **compile local engines and run models**:

* **Minimum required (discovery, weights-only downloading & SHA256 verification):** `perl` (core modules), `YAML::Tiny`, and `curl`. With only these three tools—and **no** compiler, GPU SDK, or Python installed—both `scan_hf_models.pl` and `setup_ai.pl` can discover, download, resume, and cryptographically verify all model weights (including `hf_snapshot` and `whisper` models).
* **Optional — required only for local execution (`run_model.pl`):** `git`, `cmake`, a C/C++ build toolchain, GPU SDKs (CUDA / Vulkan / Metal / ROCm), `python3` / `python3-venv`, and `espeak-ng` (for Kokoro TTS). If any optional prerequisite is missing or fails during Stage 1 (C/C++ builds) or Stage 2 (Python `venv`), `setup_ai.pl` treats it as **non-fatal**, skips generating `run_model.pl`, continues downloading and verifying model weights, and exits with status `1` to flag the incomplete environment (pass `--skip-build --skip-python` for a clean exit `0` weights-only run, or `--fail-fast` to abort immediately).

### Linux & BSD

#### 1. Weights-Only Archival (Minimal Dependencies)

Install `perl`, the `YAML::Tiny` module, and `curl`:

* Debian / Ubuntu / WSL2:
  `sudo apt-get update && sudo apt-get install -y perl libyaml-tiny-perl curl`
* Fedora / RHEL / Rocky / AlmaLinux:
  `sudo dnf install -y perl perl-YAML-Tiny curl`
* Arch Linux:
  `sudo pacman -S --needed perl perl-yaml-tiny curl`
* openSUSE:
  `sudo zypper install -y perl perl-YAML-Tiny curl`
* Alpine Linux:
  `sudo apk add perl perl-yaml-tiny curl`
* FreeBSD:
  `sudo pkg install -y perl5 p5-YAML-Tiny curl`
* OpenBSD (Perl is included in the base system):
  `doas pkg_add p5-YAML-Tiny curl`
* NetBSD:
  `sudo pkgin install perl p5-YAML-Tiny curl`

---

#### 2. Full Local Builds & Execution

For compiling native backends (such as `llama.cpp`) and running local inference, install the C/C++ build toolchain, CMake, Git, libcurl development headers, Vulkan headers/tools, Python 3, and `espeak-ng`:

* Debian / Ubuntu / WSL2:
  `sudo apt-get update && sudo apt-get install -y perl libyaml-tiny-perl git cmake build-essential curl libcurl4-openssl-dev libvulkan-dev glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3-venv espeak-ng`
* Fedora / RHEL / Rocky / AlmaLinux (enable EPEL and CRB/PowerTools first on RHEL-compatible distros):
  `sudo dnf install -y perl perl-YAML-Tiny git cmake gcc gcc-c++ make curl libcurl-devel vulkan-headers vulkan-loader-devel glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3 espeak-ng`
* Arch Linux:
  `sudo pacman -S --needed perl perl-yaml-tiny git cmake base-devel curl vulkan-headers vulkan-icd-loader shaderc vulkan-tools spirv-headers python espeak-ng`
* openSUSE:
  `sudo zypper install -y perl perl-YAML-Tiny git cmake gcc-c++ make curl libcurl-devel vulkan-headers vulkan-devel shaderc vulkan-tools spirv-headers python3 espeak-ng`
* FreeBSD (uses Clang/LLVM and `gmake`; `curl` and `python3` include headers by default):
  `sudo pkg install -y perl5 p5-YAML-Tiny git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng`
* OpenBSD (Clang, `make`, and `curl` headers are included with base/packages):
  `doas pkg_add p5-YAML-Tiny git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng`
* NetBSD:
  `sudo pkgin install perl p5-YAML-Tiny git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python311 espeak-ng`

Note: On BSD systems, if a build script invokes `make` expecting GNU Make extensions, pass `-DCMAKE_MAKE_PROGRAM=gmake` to CMake or invoke `gmake` directly.

---

#### 3. Permissions

Make the setup and model scan scripts executable on POSIX systems:

`chmod +x setup_ai.pl scan_hf_models.pl`

### macOS (Apple Silicon & Intel)

`perl` and `curl` ship with macOS. For **weights-only archival**, only `YAML::Tiny` is needed (`brew install cpanminus && cpanm YAML::Tiny`). For **full local builds and execution**, also install Xcode Command Line Tools and Homebrew build tools:

```bash
xcode-select --install
brew install git cmake python espeak-ng cpanminus
cpanm YAML::Tiny
chmod +x setup_ai.pl scan_hf_models.pl
```

### Windows (10/11)

1. *(Required for all modes)* Install **Strawberry Perl** (includes `perl` and `cpanm`), then run `cpanm YAML::Tiny`. (`curl.exe` is built into Windows 10/11.)
2. *(Optional — local builds & `run_model.pl` only)* Install **Git for Windows**, **CMake**, **Python 3** (`python.exe`), and **Visual Studio Build Tools** (*Desktop development with C++*) or **Ninja**.
3. *(Optional — GPU builds only)* Install the **NVIDIA CUDA Toolkit** and/or **LunarG Vulkan SDK**.
4. Invoke the scripts with `perl` (e.g., `perl setup_ai.pl ...`, `perl scan_hf_models.pl ...`, and `perl C:\Users\<you>\local-ai\run_model.pl ...`).

### GPU Toolkit Requirements *(Optional — Local Engine Builds Only)*

* **Older NVIDIA GPUs (Maxwell `sm_50`, Pascal `sm_61`, Volta `sm_70` e.g. Titan V / V100):** Install **CUDA 12.6** (do not use CUDA 12.8+ or CUDA 13+, which drop Volta/Pascal support in PyTorch wheels).
* **Modern NVIDIA GPUs (Turing `sm_75` through Ada `sm_89` / Hopper `sm_90`):** Install **CUDA 12.8+** or **CUDA 13.0**.
* **Blackwell NVIDIA GPUs (RTX 50xx `sm_120`, B100/B200 `sm_100`):** Requires **CUDA 12.8+** (or CUDA 13.0) and matching PyTorch `cu128`/`cu130` wheels.
* **Apple Silicon (`M1`–`M4`):** Uses macOS Metal via Xcode Command Line Tools (`-DGGML_METAL=ON` / `-DSD_METAL=ON`); no CUDA or Vulkan SDK is needed.
* **AMD / Intel / Vulkan-only or CPU-only:** The CUDA toolkit (`nvcc`) is **not** required once CUDA flags are removed from `ai_config.yaml`.

#### Important notes and disclaimers (current as of Dec 15th 2026)

1. I do not run my compute stack on anything other than Armbian/Ubuntu, so the local execution has not been verified in Windows or macOS
2. I have verified that the weights are correctly (multiple downloaders, resume, skipping existing weight files that pass SHA-256 verification) under Ubuntu/WSL2/Windows (Strawberry Perl) but since I do not have access to Macs or any of the other operating systems I cannot tell you that weight downloading works
3. I have not verified execution of a model even under Ubuntu, because I am still *SavingTheModels*

---

## 2. Adapting `ai_config.yaml` for Older vs. Newer GPUs

The shipped `ai_config.yaml` defaults to an older **12 GB NVIDIA Titan V (`sm_70`)** paired with a Vulkan backend for `stable-diffusion.cpp` and multi-GPU Vulkan fallback in `llama.cpp`. This is the hardware I use, which for the most part is reserved for accelerating statistical models (not LLMs) with `OpenMP`: a high `FP64` card is sufficient for my purposes (and for the very small LLMs I use). Use the table and recipes below to configure any GPU generation (but note that I can only vouch for `sm_70`).

### GPU Architecture Matrix

| GPU Family | `CMAKE_CUDA_ARCHITECTURES` | Recommended `stable-diffusion.cpp` Backend | Recommended PyTorch `index_url` & `torch_pkgs` |
| :--- | :--- | :--- | :--- |
| **Pascal** (GTX 10xx, P100) | `61` (or `60` for P100) | `-DSD_VULKAN=ON` *(CUDA lacks BF16 kernels)* | `cu126` + `torch==2.14.0`, `torchvision==0.29.0` |
| **Volta** (Titan V, V100) | `70` | `-DSD_VULKAN=ON` *(avoids `bf16.cu` build error)* | `cu126` + `torch==2.14.0`, `torchvision==0.29.0` |
| **Turing** (RTX 20xx, T4) | `75` | `-DSD_CUDA=ON` or `-DSD_VULKAN=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| **Ampere** (A100, RTX 30xx) | `80` (A100) / `86` (RTX 30xx) | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| **Ada Lovelace** (RTX 40xx, L40S) | `89` | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| **Hopper** (H100, H200) | `90` | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| **Blackwell** (B100/B200, RTX 50xx) | `100` (datacenter) / `120` (RTX 50xx) | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| **Apple Silicon** (`M1`–`M4`) | *(remove CUDA/Vulkan; use `-DGGML_METAL=ON`)* | `-DSD_METAL=ON` | *(omit `index_url`; default PyPI `torch` uses MPS)* |
| **AMD Radeon / Instinct** | *(remove CUDA flags)* | `-DSD_VULKAN=ON` or `-DSD_HIPBLAS=ON` | `https://download.pytorch.org/whl/rocm6.2` *(or current ROCm index)* |
| **Intel Arc / Integrated** | *(remove CUDA flags)* | `-DSD_VULKAN=ON` | `https://download.pytorch.org/whl/xpu` or `/cpu` |
| **CPU-Only** | *(remove GPU flags)* | *(omit `-DSD_*` GPU flags)* | `https://download.pytorch.org/whl/cpu` |

> **Tip for mixed NVIDIA rigs:** CMake accepts semicolon-separated architectures (e.g., `-DCMAKE_CUDA_ARCHITECTURES=86;89`) or `-DCMAKE_CUDA_ARCHITECTURES=native` to auto-detect the installed GPU(s) at build time. You can also keep `-DGGML_VULKAN=ON` alongside `-DGGML_CUDA=ON` in `llama.cpp` if you have a secondary non-NVIDIA card (such as an AMD Radeon Pro).

### Example 1: Modern NVIDIA GPU (e.g., RTX 4090 `89` or RTX 5090 `120`)

Update `infra` and `python` in `ai_config.yaml` to target your compute capability, enable native CUDA in `stable-diffusion.cpp`, and use unpinned modern PyTorch wheels:

```yaml
infra:
  - name: llama.cpp
    repo: https://github.com/ggml-org/llama.cpp.git
    recursive: 0
    cmake:
      - -DGGML_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120   # 86=RTX 30xx | 89=RTX 40xx | 120=RTX 50xx | native
      - -DLLAMA_CURL=ON
      - -DCMAKE_BUILD_TYPE=Release
    targets:
      - llama-server
      - llama-cli

  - name: whisper.cpp
    repo: https://github.com/ggml-org/whisper.cpp.git
    recursive: 0
    cmake:
      - -DGGML_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120
      - -DCMAKE_BUILD_TYPE=Release
    targets: []

  - name: stable-diffusion.cpp
    repo: https://github.com/leejet/stable-diffusion.cpp.git
    recursive: 1
    cmake:
      - -DSD_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120
      - -DCMAKE_BUILD_TYPE=Release
    targets: []

python:
  index_url: https://download.pytorch.org/whl/cu128   # or cu130 for CUDA 13
  torch_pkgs:
    - torch
    - torchvision
    - torchaudio
```

### Example 2: AMD / Intel / Vulkan-Only (No CUDA Toolkit Needed)

Replace the CUDA flags with Vulkan across all three engines (or `-DGGML_HIP=ON` / `-DSD_HIPBLAS=ON` for AMD ROCm):

```yaml
infra:
  - name: llama.cpp
    repo: https://github.com/ggml-org/llama.cpp.git
    recursive: 0
    cmake:
      - -DGGML_VULKAN=ON
      - -DLLAMA_CURL=ON
      - -DCMAKE_BUILD_TYPE=Release
    targets:
      - llama-server
      - llama-cli

  - name: whisper.cpp
    repo: https://github.com/ggml-org/whisper.cpp.git
    recursive: 0
    cmake:
      - -DGGML_VULKAN=ON
      - -DCMAKE_BUILD_TYPE=Release
    targets: []

  - name: stable-diffusion.cpp
    repo: https://github.com/leejet/stable-diffusion.cpp.git
    recursive: 1
    cmake:
      - -DSD_VULKAN=ON
      - -DCMAKE_BUILD_TYPE=Release
    targets: []
```

### Tuning Model `flags` and Quants by VRAM Tier

The default model `flags` in `ai_config.yaml` are tuned to fit comfortably on a **12 GB** card. On newer high-VRAM cards, adjust them for higher speed and precision:

* **8–12 GB VRAM (Titan V, RTX 3060 12 GB, RTX 4070 12 GB):** Keep defaults as shipped—`Q4_K_M`/`UD-Q4_K_XL` quants, `-ctk q8_0 -ctv q8_0`, `-ot ".ffn_.*_exps.=CPU"` on 20B–30B MoE models, and `--clip-on-cpu --vae-tiling` on FLUX.1.
* **16 GB VRAM (RTX 4070 Ti Super, RTX 4080, RTX 5080):** Bump 9B–14B dense models to `Q6_K` or `Q8_0` (via `default_quant` or `--quant Q6_K` at runtime) and raise `-c 32768`. Keep `-ot ".ffn_.*_exps.=CPU"` on 26B–30B MoE models, or offload only part of the experts.
* **24–32+ GB VRAM (RTX 3090, RTX 4090, RTX 5090, L40S, RTX PRO 6000):**
  * **MoE models (`gpt-oss-20b`, `gemma4-26b-moe`, `qwen3-30b-moe`):** Remove `-ot ".ffn_.*_exps.=CPU"` so all routed experts stay in VRAM for maximum tokens/sec.
  * **Dense LLMs:** Switch `default_quant` (or runtime `--quant`) to `Q8_0`, raise context (`-c 32768` or `-c 65536`), and optionally drop `-ctk q8_0 -ctv q8_0` to use unquantized FP16 KV cache.
  * **FLUX.1 (`flux1-schnell`):** Remove `--clip-on-cpu` (and `--vae-tiling` on 24 GB+) and launch with `--quant Q8_0` for faster, higher-fidelity generation.
* **Disk space optimization (`defaults.exclude_regex`):** By default `setup_ai.pl` downloads all `.gguf` quants in each repo so you can switch quants later without re-downloading. Uncomment `exclude_regex: '(?i)(?:bf16|f16)(?:-\d+-of-\d+)?\.gguf$'` in `ai_config.yaml` to skip raw 16-bit weights and cut storage usage by ~40%.

After changing `infra` flags in `ai_config.yaml`, rebuild the C/C++ engines without touching Python or downloaded weights (CPU core count is detected automatically across OSes, or override with `--jobs N`):

```bash
./setup_ai.pl --dir ~/local-ai --skip-python --skip-models
```

On Windows (PowerShell):

```powershell
perl setup_ai.pl --dir "$env:USERPROFILE\local-ai" --skip-python --skip-models
```


---

## 3. Configuration Structure (`ai_config.yaml`)

* **`defaults`**: Global regexes applied to Hugging Face GGUF repos:
  * `quant_regex`: Pattern selecting which `.gguf` files to download (default: `(?i)\.gguf$`; `mmproj` files are handled separately).
  * `exclude_regex`: Optional exclusion pattern (e.g., to skip `bf16`/`f16` weights).
* **`infra`**: List of C/C++ repositories (`name`, `repo`, optional pinned `rev` tag/commit SHA, `recursive`, `cmake` flags, `targets`) cloned into `<--dir>/<name>` and built into `<--dir>/<name>/build`. Single-config (`build/bin/<target>`) and multi-config CMake outputs (`build/bin/Release/<target>.exe`, `build/Release/<target>.exe` on Visual Studio / Xcode) are resolved automatically.
* **`python`**: Virtual environment configuration (`index_url`, `torch_pkgs`, `extra_pkgs`) installed into `<--dir>/venv` (automatically resolving `bin/python` on POSIX and `Scripts\python.exe` on Windows via `python -m pip`).
* **`models`**: Catalog entries with:
  * `id`: Unique model identifier used by `--models` and `run_model.pl`.
  * `tier`: Logical group used by `--tiers` (`sweetspot`, `fast`, `moe`, `strata`, `vision_ocr`, `image`, `rag`, `audio`, `encoders`, `tts_py`, `ocr_py`, `video`).
  * `kind`: Download/launch handler—`hf_gguf` (LLM/VLM/RAG GGUF), `sd_flux` (FLUX.1 GGUF + VAE/CLIP/T5), `sd_single` (single-file safetensors like SDXL), `whisper` (GGML Whisper model resolved from `ggerganov/whisper.cpp` or `akashmjn/tinydiarize-whisper.cpp` for `tdrz` models and downloaded via the resumable `curl` + SHA256 worker pool without requiring `bash` or a pre-cloned `whisper.cpp` repo), or `hf_snapshot` (full Hugging Face repo snapshot downloaded through the resumable `curl` + SHA256 worker pool for Python or Strata models, so `--skip-python` also works for snapshot tiers).
  * `default_quant`: Regex choosing which downloaded GGUF `run_model.pl` selects by default.
  * `mmproj`: Optional regex matching the multimodal projector `.gguf` for vision/OCR models.
  * `flags`: Default runtime arguments passed to `llama-server` or `sd-cli`.

### Runtime Engine Flags Used in `ai_config.yaml`

#### `llama-server` Flags (`hf_gguf` models)

| Flag | Meaning |
| :--- | :--- |
| `-ngl 99` | Offload up to 99 transformer layers to GPU (effectively all layers for standard models). |
| `-fa on` | Enable Flash Attention to lower VRAM usage and speed up long-context attention. |
| `-ctk q8_0` / `-ctv q8_0` | Quantize the Key (`K`) and Value (`V`) attention caches to 8-bit (`q8_0`), cutting KV-cache VRAM roughly in half with minimal quality loss. |
| `-c N` | Context window size in tokens (e.g., `16384`, `32768`). Larger values consume more VRAM. |
| `-ot ".ffn_.*_exps.=CPU"` | Tensor-override rule that places MoE routed expert FFN tensors on system RAM/CPU while keeping attention and shared layers on GPU. Remove on 24–32 GB+ GPUs. |
| `--embeddings --pooling cls` | Serve text embedding vectors via the `/v1/embeddings` endpoint using CLS pooling (e.g., `bge-m3`). |
| `--reranking` | Serve document reranking scores via the `/v1/rerank` endpoint (e.g., `bge-reranker-v2-m3`). |

#### `sd-cli` Flags (`sd_flux` / `sd_single` models)

| Flag | Meaning |
| :--- | :--- |
| `--cfg-scale N` | Classifier-Free Guidance scale (`1.0` for distilled FLUX.1-schnell, `7.0` for SDXL). |
| `--sampling-method NAME` | Diffusion sampler (`euler` for FLUX.1, `euler_a` for SDXL). |
| `--steps N` | Number of denoising steps (`4` for FLUX.1-schnell, `25` for SDXL). |
| `-H N -W N` | Output image height and width in pixels (default `1024 x 1024`). |
| `--clip-on-cpu` | Run CLIP/T5 text encoders on CPU RAM to save VRAM on 12 GB cards. Remove on 24 GB+ GPUs. |
| `--vae-tiling` | Decode the VAE in spatial tiles to prevent out-of-memory spikes at high resolution. |

---

## 4. `setup_ai.pl` Command Parameters

Run `./setup_ai.pl --help` (or `perl setup_ai.pl --help` on Windows) at any time to view the built-in parameter reference.

### Complete Parameter Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config FILE` | `ai_config.yaml` | Path to the YAML configuration file describing `defaults`, `infra`, `python`, and `models`. |
| `--dir PATH` | `~/local-ai` | Root installation directory (`$HOME/local-ai` on POSIX, `%USERPROFILE%\local-ai` on Windows) for cloned C/C++ repos, compiled binaries, the Python `venv`, and `run_model.pl`. |
| `--models-dir PATH` | `<--dir>/models` | Directory where downloaded weights are stored. Separate from `--dir` so binaries can live on NVMe while multi-hundred-GB weights sit on HDD/RAID/NAS storage. |
| `--tiers LIST` | `all` | Comma-separated list of model tiers from `ai_config.yaml` to list, measure, verify, or download (e.g., `sweetspot,encoders,rag`). |
| `--models LIST` | *(empty)* | Comma-separated list of specific model IDs to process (e.g., `qwen3-14b,flux1-schnell`). When specified, **overrides `--tiers`**. |
| `--parallel N` | `1` | Number of concurrent worker processes for `curl` downloads and SHA256 verification across POSIX (`fork` + pipes via `STM::Pool::POSIX`) and Windows (`system(1, ...)` background worker processes + append-only NDJSON spools via `STM::Pool::Win32Spawn`). Values below `1` clamp to `1`; values above `32` clamp to `32` on Windows (Win32 64-handle wait-table limit). |
| `--jobs N` | auto-detected cores (fallback `4`) | Parallel compilation threads passed to `cmake --build -j N` (auto-detected via `NUMBER_OF_PROCESSORS` on Windows or `nproc` / `getconf _NPROCESSORS_ONLN` / `sysctl -n hw.ncpu` on Linux/macOS/BSD). Lower this if compiling CUDA/Vulkan kernels causes high RAM pressure. |
| `--progress` / `--no-progress` | auto (on if ANSI TTY) | Displays a live multi-line progress dashboard showing overall batch progress plus per-worker progress bars, speed (`MB/s`), ETA, and check/verify phases across POSIX TTYs and ANSI-capable Windows terminals (Windows Terminal, ConPTY, `ANSICON`, or `Win32::Console::ANSI`, adapting column width via `COLUMNS`, `tput cols`, or `Win32::Console`), falling back to `curl --progress-bar` on legacy non-ANSI interactive consoles with `--parallel 1`. Automatically disabled when stdout is redirected or ANSI is unsupported; pass `--no-progress` for plain log lines. |
| `--verify` / `--no-verify` | `--verify` (on) | When enabled, computes SHA256 hashes of downloaded files against Hugging Face `lfs.oid` metadata. Existing files with matching hashes are skipped; mismatched files are deleted and re-downloaded. Once a file passes SHA256 verification, its stat fingerprint (`size`, `mtime`, `ctime`, `ino`) and expected `lfs.oid` hash are cached in `<--models-dir>/.verified_hashes.json` so subsequent runs fast-skip unchanged files (`SKIP cached-sha256`), while automatically re-hashing if the file or upstream `lfs.oid` changes. Pass `--no-verify` to skip hashing. |
| `--verify-only` | off | Audits already-downloaded `hf_gguf`, `hf_snapshot`, `sd_flux` (including `vae`/`clip_l`/`t5xxl` auxiliary weights), and `sd_single` files (plus `mmproj`) for the selected tiers/models against Hugging Face `lfs.oid` SHA256 hashes (or byte sizes for non-LFS files) without building or downloading. It always performs a full on-disk SHA256 read (bypassing `.verified_hashes.json`), making it the dedicated deep integrity audit for detecting silent storage corruption. Reports `PASS`, `FAIL`, `MISSING`, or `NO_HASH` and exits with status `1` if any file fails or is missing. |
| `--dry-run-size` | off | Queries exact file counts and byte totals via the Hugging Face API and HTTP `HEAD` requests for the selected tiers/models, prints a breakdown table + total GB/TB, and exits without writing to disk. |
| `--list` | off | Prints a formatted table (`ID`, `TIER`, `KIND`, `SOURCE`) of all selected models from `ai_config.yaml` and exits. |
| `--skip-build` | off | Skips Stage 1 (cloning/pulling and compiling `llama.cpp`, `whisper.cpp`, and `stable-diffusion.cpp`) without checking or warning on missing `git`/`cmake`/`nvcc`. Combine with `--skip-python` for a clean weights-only download. |
| `--skip-python` | off | Skips Stage 2 (creating/updating `<--dir>/venv` and installing PyTorch/Python packages) without checking or warning on missing Python 3. All weights (including `hf_snapshot`) still download via `curl`. |
| `--skip-models` | off | Skips Stage 3 (downloading weights). If `<--dir>/run_model.pl` already exists, it is preserved rather than overwritten; if it was previously withheld due to a failed environment stage, re-running with `--resume --skip-models` after fixing the environment generates `run_model.pl` from `.installed_catalog.json`. |
| `--resume` | off | Safe recovery mode: skips already-built C/C++ engines and an already-provisioned Python `venv` without deleting them, retries any previously failed environment stages, resumes partial `.part` downloads, and generates/updates `run_model.pl` once environment stages succeed. Already-verified files are fast-skipped via `<--models-dir>/.verified_hashes.json` rather than re-hashed on every resume. |
| `--retries N` | `5` | Maximum *inline* retry attempts with exponential backoff (capped at 60s) per HF API request or file download. |
| `--retry-passes N` | `2` | Number of automatic end-of-batch retry passes for any files or HF API resolutions that failed during the main batch (set `0` to disable). Runs at max 2 workers. |
| `--retry-wait SEC` | `30` | Cooldown wait in seconds before starting each end-of-batch retry pass. |
| `--timeout SEC` | `120` | Stall/request timeout in seconds applied to `curl` (`--speed-time` / API `--max-time`; values below `10` clamp to `10`). |
| `--fail-fast` | off | Abort immediately on the first failed **environment stage (Stage 1/2)** or **model/file (Stage 3)** instead of treating Stage 1/2 as non-fatal and continuing through remaining stages and end-of-batch retry passes. |
| `-h`, `--help` | off | Displays full CLI documentation and exits. |

> **Non-fatal environment setup & exit status:** By default (without `--fail-fast`), if Stage 1 (C/C++ build tools or compilation) or Stage 2 (Python 3 or `pip`) fails, `setup_ai.pl` logs a warning, **proceeds to Stage 3 to download and SHA256-verify model weights**, updates `<--dir>/.installed_catalog.json`, **does not generate (or invoke) `run_model.pl`**, and exits with status `1` so scripts know environment setup was incomplete. Passing `--skip-build --skip-python` performs a clean weights-only download with exit status `0` (and skips generating `run_model.pl` if no built engines or Python `venv` exist).

### Environment Variables for `setup_ai.pl`

* **`HF_TOKEN`**: Optional Hugging Face access token (`export HF_TOKEN=hf_...` on POSIX, `$env:HF_TOKEN="hf_..."` in PowerShell, or `set HF_TOKEN=hf_...` in `cmd.exe`). Passed as an `Authorization: Bearer` header to Hugging Face API queries and `curl` downloads—required for gated repositories and helpful for avoiding anonymous rate limits.

### Common Workflows

```bash
# 1. Inspect the catalog and check exact download sizes before pulling:
./setup_ai.pl --config ai_config.yaml --list
./setup_ai.pl --config ai_config.yaml --tiers sweetspot,encoders --dry-run-size

# 2. Weights-only archival download (requires only perl, YAML::Tiny, and curl — no compiler, GPU SDK, or Python):
./setup_ai.pl --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --skip-build --skip-python \
    --parallel 4

# 3. Full initial build + parallel download (binaries on NVMe, weights on bulk storage):
./setup_ai.pl --config ai_config.yaml \
    --dir ~/local-ai \
    --models-dir /mnt/storage/ai-models \
    --jobs 8 \
    --parallel 4

# 4. Rebuild only the C/C++ engines (e.g., after changing CUDA/Vulkan flags):
./setup_ai.pl --config ai_config.yaml --dir ~/local-ai --skip-python --skip-models --jobs 8

# 5. Pull specific tiers or models later (skipping C++ rebuild and venv setup):
./setup_ai.pl --config ai_config.yaml --models-dir /mnt/storage/ai-models \
    --skip-build --skip-python --tiers encoders,rag --parallel 4

# 6. Finish environment setup and generate run_model.pl later (without re-downloading weights):
./setup_ai.pl --config ai_config.yaml --dir ~/local-ai --models-dir /mnt/storage/ai-models \
    --resume --skip-models

# 7. Audit local weights against Hugging Face SHA256 checksums / sizes without downloading:
./setup_ai.pl --config ai_config.yaml --models-dir /mnt/storage/ai-models --verify-only
```

#### Common Workflows (Windows PowerShell)

```powershell
# 1. Inspect the catalog and check exact download sizes before pulling:
perl setup_ai.pl --config ai_config.yaml --list
perl setup_ai.pl --config ai_config.yaml --tiers sweetspot,encoders --dry-run-size

# 2. Weights-only archival download (requires only Strawberry Perl, YAML::Tiny, and built-in curl.exe):
perl setup_ai.pl --config ai_config.yaml `
    --models-dir D:\ai-models `
    --skip-build --skip-python `
    --parallel 4

# 3. Full initial build + parallel download (binaries on NVMe, weights on bulk storage):
perl setup_ai.pl --config ai_config.yaml `
    --dir "$env:USERPROFILE\local-ai" `
    --models-dir D:\ai-models `
    --jobs 8 `
    --parallel 4

# 4. Rebuild only the C/C++ engines (e.g., after changing CUDA/Vulkan flags):
perl setup_ai.pl --config ai_config.yaml --dir "$env:USERPROFILE\local-ai" --skip-python --skip-models --jobs 8

# 5. Pull specific tiers or models later (skipping C++ rebuild and venv setup):
perl setup_ai.pl --config ai_config.yaml --models-dir D:\ai-models `
    --skip-build --skip-python --tiers encoders,rag --parallel 4

# 6. Finish environment setup and generate run_model.pl later (without re-downloading weights):
perl setup_ai.pl --config ai_config.yaml --dir "$env:USERPROFILE\local-ai" --models-dir D:\ai-models `
    --resume --skip-models

# 7. Audit local weights against Hugging Face SHA256 checksums / sizes without downloading:
perl setup_ai.pl --config ai_config.yaml --models-dir D:\ai-models --verify-only
```

> **Note on incremental downloads:** `setup_ai.pl` tracks installed models in `<--dir>/.installed_catalog.json`, so adding a new tier or retrying specific `--models` automatically merges them into `run_model.pl` (once environment stages succeed or an existing runtime is present) while keeping previously installed models and pruning any whose files were removed from disk. When `--skip-models` is set, an existing `run_model.pl` is left untouched; if `run_model.pl` was previously withheld due to an environment failure, running `--resume --skip-models` after fixing the environment generates it from `.installed_catalog.json`.

---

## 5. `run_model.pl` Command Parameters

`setup_ai.pl` generates `<--dir>/run_model.pl` wired to your compiled binaries, Python `venv`, and model paths (replacing the process via `exec()` on POSIX and running synchronously in the foreground via `system()` on Windows). Run `~/local-ai/run_model.pl --help` (or `perl C:\Users\<you>\local-ai\run_model.pl --help` on Windows) to see all options and installed models.

> **When `run_model.pl` is withheld:** `setup_ai.pl` does **not** generate (or invoke) `run_model.pl` if Stage 1 (C/C++ build) or Stage 2 (Python `venv`) fails, or during a `--skip-build --skip-python` weights-only run on a machine with no built engines or Python `venv`. Downloaded weights are still recorded in `<--dir>/.installed_catalog.json`, and running `setup_ai.pl --resume --skip-models` after installing/fixing the build and Python environments generates `run_model.pl` automatically.

### Parameter Reference

| Argument / Env Var | Applies To | Description |
| :--- | :--- | :--- |
| `-h`, `--help` | All | Print usage, parameter explanations, and all installed model IDs with their types. |
| `<id>` | All | Model ID from `ai_config.yaml` (e.g., `qwen3-14b`, `flux1-schnell`, `biobert-v1.1`). |
| `--quant PATTERN` (or `--quant=PATTERN`) | `llm`, `sd_flux` | Case-insensitive substring matched against downloaded `.gguf` filenames in the model directory (e.g., `Q8_0`, `Q6_K`, `UD-Q4_K_XL`), overriding `default_quant`. |
| `"prompt"` | `sd_flux`, `sd_single` | Text prompt passed to `sd-cli -p`. |
| `[output.png]` | `sd_flux`, `sd_single` | Output PNG path (default: `<id>_out.png`). |
| `[extra args...]` | `llm`, `sd_flux`, `sd_single` | Any remaining arguments are appended verbatim to `llama-server` or `sd-cli` (e.g., `-c 32768`, `--steps 8`, `--seed 42`). |
| `HOST` *(env)* | `llm` | Bind address for `llama-server` (default: `127.0.0.1` loopback-only; set `HOST=0.0.0.0` explicitly to expose on LAN). |
| `PORT` *(env)* | `llm` | Listening port for `llama-server` OpenAI-compatible API + Web UI (default: `8080`, validated `1`–`65535`). |
| `CUDA_VISIBLE_DEVICES` *(env)* | NVIDIA CUDA | Comma-separated NVIDIA GPU index(es) exposed to the process (e.g., `0` or `0,1`). |
| `GGML_VK_VISIBLE_DEVICES` *(env)* | Vulkan | Comma-separated Vulkan device index(es) for Vulkan-compiled binaries (`llama.cpp`, `stable-diffusion.cpp`). |
| `HIP_VISIBLE_DEVICES` *(env)* | AMD ROCm | Comma-separated AMD GPU index(es) for ROCm/HIP builds. |

### Examples

```bash
# List installed models and launcher options:
~/local-ai/run_model.pl --help

# Start an LLM server (OpenAI-compatible API + Web UI at http://localhost:8080):
CUDA_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl qwen3-14b

# Override quantization, port, and context window at runtime (e.g., on a 24+ GB GPU):
PORT=8081 CUDA_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl qwen3-14b --quant Q8_0 -c 32768

# Run a Vulkan-compiled image model on a specific GPU:
GGML_VK_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl flux1-schnell "a desert observatory at dusk" out.png

# Generate an SDXL image with extra sd-cli flags (e.g., fixed seed):
CUDA_VISIBLE_DEVICES=0 ~/local-ai/run_model.pl sdxl-base "vintage oscilloscope studio photo" sdxl.png --seed 42

# Print the local snapshot directory and Python venv path for PyTorch/Strata models:
~/local-ai/run_model.pl biobert-v1.1
```

#### Windows Examples (PowerShell)

```powershell
# List installed models and launcher options:
perl "$env:USERPROFILE\local-ai\run_model.pl" --help

# Start an LLM server (OpenAI-compatible API + Web UI at http://localhost:8080):
$env:CUDA_VISIBLE_DEVICES = "0"
perl "$env:USERPROFILE\local-ai\run_model.pl" qwen3-14b

# Override quantization, port, and context window at runtime (e.g., on a 24+ GB GPU):
$env:PORT = "8081"
$env:CUDA_VISIBLE_DEVICES = "0"
perl "$env:USERPROFILE\local-ai\run_model.pl" qwen3-14b --quant Q8_0 -c 32768

# Run a Vulkan-compiled image model on a specific GPU:
$env:GGML_VK_VISIBLE_DEVICES = "0"
perl "$env:USERPROFILE\local-ai\run_model.pl" flux1-schnell "a desert observatory at dusk" out.png

# Generate an SDXL image with extra sd-cli flags (e.g., fixed seed):
$env:CUDA_VISIBLE_DEVICES = "0"
perl "$env:USERPROFILE\local-ai\run_model.pl" sdxl-base "vintage oscilloscope studio photo" sdxl.png --seed 42

# Print the local snapshot directory and Python venv path for PyTorch/Strata models:
perl "$env:USERPROFILE\local-ai\run_model.pl" biobert-v1.1
```

---

## 6. Recovery & Network Troubleshooting

`setup_ai.pl` is designed to be safely re-run after network drops, timeouts, or Hugging Face CDN errors without deleting compiled engines or completed weights:

* **Unified resumable `curl` pool:** GGUFs, FLUX/SDXL components, Whisper GGML weights, and `hf_snapshot` repos all bypass `hf_xet` and resume in place.
* **Atomic `.part` staging:** Files download to `<file>.part`, verify exact byte size + SHA256, and only rename to the final filename on success.
* **Automatic end-of-batch retry passes:** Failed items automatically cool down (`--retry-wait`) and retry (`--retry-passes`) at reduced concurrency.
* **Concurrency & interrupt safety:** `<--models-dir>/.setup_ai.lock` blocks overlapping runs, and `Ctrl-C` / `SIGTERM` / `SIGBREAK` cleanly terminates both POSIX worker process groups and Windows parallel worker processes (plus grandchild `curl` / `curl.exe` children via a batch stop-sentinel and `CURL_PID` `TerminateProcess` fallback), unlinks temporary `HF_TOKEN` and IPC spool files, flushes verified hashes to `.verified_hashes.json`, and preserves `.part` files for `--resume`.
* **Non-fatal environment failures:** Missing `git`/`cmake`/`nvcc`/Python 3 or failed C++ compilation / `pip` installs will not block Stage 3 weight downloads (unless `--fail-fast` is set). Downloaded weights are verified and recorded in `<--dir>/.installed_catalog.json`, `run_model.pl` is withheld, and `setup_ai.pl` exits with status `1` along with a `--resume --skip-models` command to finish environment setup and generate `run_model.pl` once the toolchain issue is resolved.
* **Resuming after an interrupted run:** Re-run with `--resume`. Already-built C/C++ engines and the Python `venv` are skipped, completed files pass verification and are skipped, partial `.part` downloads resume in place, and previously installed models are preserved in `<--dir>/.installed_catalog.json` when regenerating `run_model.pl`.
* **Cached SHA256 ledger:** `<--models-dir>/.verified_hashes.json` stores the `stat` fingerprint (`size`, `mtime`, `ctime`, `ino`) and expected `lfs.oid` of each downloaded model file. It flushes automatically every ~30s, on batch completion, and on `Ctrl-C` / `SIGTERM` / `SIGHUP` so `--resume` fast-skips already-verified files whenever nothing has changed. Deleting it forces a fresh full re-hash on the next run.

```bash
# Resume a full run after a timeout without rebuilding engines or venv:
./setup_ai.pl --config ai_config.yaml \
    --dir ~/local-ai \
    --models-dir /mnt/storage/ai-models \
    --resume --parallel 4

# Retry only specific failed models (run_model.pl retains all previously installed models):
./setup_ai.pl --config ai_config.yaml \
    --dir ~/local-ai \
    --models-dir /mnt/storage/ai-models \
    --resume --timeout 180 --retries 8 \
    --models qwen4-35b-a3b-strata,wan2.1-t2v-1.3b
```

On Windows (PowerShell):

```powershell
# Resume a full run after a timeout without rebuilding engines or venv:
perl setup_ai.pl --config ai_config.yaml `
    --dir "$env:USERPROFILE\local-ai" `
    --models-dir D:\ai-models `
    --resume --parallel 4

# Retry only specific failed models (run_model.pl retains all previously installed models):
perl setup_ai.pl --config ai_config.yaml `
    --dir "$env:USERPROFILE\local-ai" `
    --models-dir D:\ai-models `
    --resume --timeout 180 --retries 8 `
    --models qwen4-35b-a3b-strata,wan2.1-t2v-1.3b
```

---

## 7. Discovering & Auditing Models (`scan_hf_models.pl`)

`scan_hf_models.pl` is a companion Perl script that queries the Hugging Face Hub API to discover new models not yet listed in `ai_config.yaml`, filter candidates by permissive license and regex rules, preview generated YAML entries without downloading weights, and check existing catalog models for upstream file changes.

It shares the exact same minimal cross-OS dependencies as `setup_ai.pl` (`perl`, `YAML::Tiny`, and `curl`).

### Default Permissive License Allowlist

By default, `scan_hf_models.pl` only accepts repositories whose Hugging Face metadata (`cardData.license`, `license`, or `license:<id>` tags) matches one of the following permissive identifiers:

`mit`, `apache-2.0`, `bsd-2-clause`, `bsd-3-clause`, `isc`, `cc0-1.0`, `cc-by-4.0`, `bsl-1.0`, `zlib`, `unlicense`, `wtfpl`, `cdla-permissive-1.0`, `cdla-permissive-2.0`

Repositories with missing (`none`), custom, or non-permissive licenses are skipped unless overridden via `--add-license`, `--licenses`, or `--allow-any-license`.

---

### Complete Parameter Reference (`scan_hf_models.pl`)

#### Query & Filtering Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config FILE` | `ai_config.yaml` | Path to the existing YAML catalog used to deduplicate already-configured repositories (and the target file for `--append`). |
| `--author ORG` | none | Hugging Face user or organization to scan (repeatable, e.g., `--author Qwen --author answerdotai`). |
| `--search TERM` | none | Substring query passed to `/api/models` (repeatable, e.g., `--search GGUF --search Coding`). |
| `--filter TAG` | none | Hugging Face Hub filter tag passed to `/api/models` (repeatable, e.g., `--filter gguf`). |
| `--limit N` | `50` | Maximum number of repositories returned per API query. |
| `--sort FIELD` | `lastModified` | Result ordering on Hugging Face: `lastModified`, `downloads`, `likes`, or `createdAt`. |
| `--match REGEX` | none | Perl regex; only repository IDs (`org/repo`) matching this pattern are kept. |
| `--exclude REGEX` | none | Perl regex; repository IDs matching this pattern are skipped (useful for filtering out oversized parameter counts). |
| `--include-gated` | off | Include gated repositories that require license acceptance on Hugging Face (excluded by default). |
| `--permissive-only` / `--no-permissive-only` | on | Enforce the permissive license allowlist (`--no-permissive-only` disables license filtering). |
| `--allow-any-license` | off | Shorthand alias for `--no-permissive-only`; includes repositories with non-permissive or missing license metadata. |
| `--licenses LIST` | built-in list | Comma-separated list of lowercase Hub license IDs that **replaces** the built-in permissive allowlist (e.g., `--licenses mit,apache-2.0`). |
| `--add-license ID` | none | Adds an extra lowercase license identifier onto the built-in allowlist (repeatable). |
| `--api-license-filter` | off | Appends `filter=license:<id>` parameters directly to `/api/models` requests in addition to local filtering. |
| `--timeout SEC` | `30` | Maximum `curl` request timeout in seconds for each Hugging Face API call (clamped to minimum `5`s, with `--connect-timeout` and 3-attempt automatic retry/backoff). |

#### Preview, Output & Update Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | off | Preview mode: prints discovered candidates, skip summary counts, and generated YAML to stdout without writing `--out`, modifying `--config`, or downloading weights. Uses fast name/tag `kind` inference unless `--inspect-files` is also passed. |
| `--inspect-files` | off | Queries `/tree/main?recursive=true` on each candidate repository to detect `.gguf` files accurately and report exact file counts and total size in GB. |
| `--tier NAME` | `sweetspot` | Tier label assigned to newly generated YAML entries (e.g., `sweetspot`, `fast`, `moe`, `encoders`, `vision_ocr`). |
| `--kind KIND` | `auto` | Entry type for generated YAML blocks: `auto` (detects `hf_gguf` vs. `hf_snapshot`), `hf_gguf`, or `hf_snapshot`. Generated `hf_gguf` entries set `default_quant` to `(?i)(?:UD-Q4_K_XL\|Q4_K_M).*\.gguf$`. |
| `--out FILE` | off | Atomically writes candidate entries as a standalone LF-formatted YAML file for manual review before merging into `ai_config.yaml` (suppressed in `--dry-run`). |
| `--append` | off | Appends newly discovered LF-formatted YAML entries cleanly to the end of `--config` (suppressed in `--dry-run`). |
| `--check-updates` | off | Inspects repositories already listed in `--config` against local files in `--models-dir` (honoring `quant_regex`, `exclude_regex`, and `mmproj` rules on `hf_gguf` and `sd_flux` repos), flagging missing, `0`-byte truncated, or size-mismatched files. |
| `--models-dir PATH` | `<--dir>/models` | Local model weights directory compared when running `--check-updates`. |
| `--dir PATH` | `~/local-ai` | Base installation directory (`$HOME/local-ai` on POSIX, `%USERPROFILE%\local-ai` on Windows) used to derive `--models-dir` if `--models-dir` is omitted. |
| `--help`, `-h` | — | Prints CLI usage and exits. |

*(Environment variable: set `HF_TOKEN=hf_...` via `export` on POSIX, `$env:HF_TOKEN` in PowerShell, or `set` in `cmd.exe` before running large scans to increase Hugging Face API rate limits or inspect gated repositories.)*

---

### Usage Examples

#### 1. Dry-Run Preview (No Files Written or Downloaded)

```bash
# Scan an organization for recent permissive models without changing any files:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --author Qwen \
    --limit 30 \
    --dry-run

# Inspect a specific repository and include file counts and total size in GB:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --author banyohavlusu23 \
    --search Qwen4-35B-A3B-Fable-5-Coding-Distilled-GGUF \
    --inspect-files \
    --dry-run
```

#### 2. Wide Discovery Search & Staging File Review

```bash
# Wide search for popular permissive GGUF repos, excluding 70B+ models, saved to a staging file:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --search "Coding" \
    --search "MoE" \
    --filter "gguf" \
    --sort downloads \
    --limit 100 \
    --exclude '(?i)(70b|120b|235b|405b|671b)' \
    --tier moe \
    --out candidates.yaml
```

#### 3. Customizing License Filters

```bash
# Restrict candidates strictly to MIT and Apache 2.0:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --author answerdotai \
    --licenses mit,apache-2.0 \
    --tier encoders \
    --dry-run

# Inspect all repositories regardless of license tag (useful for troubleshooting why a repo was skipped):
./scan_hf_models.pl \
    --config ai_config.yaml \
    --author banyohavlusu23 \
    --allow-any-license \
    --include-gated \
    --dry-run
```

#### 4. Appending a Model & Installing Selectively with `setup_ai.pl`

```bash
# 1. Append the vetted model directly to ai_config.yaml under the moe tier:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --author banyohavlusu23 \
    --search Qwen4-35B-A3B-Fable-5-Coding-Distilled-GGUF \
    --tier moe \
    --append

# 2. Check exact download size before pulling weights:
./setup_ai.pl \
    --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --models qwen4-35b-a3b-fable-5-coding-distilled-gguf \
    --dry-run-size

# 3. Download, SHA256-verify, and register the new model in run_model.pl:
./setup_ai.pl \
    --config ai_config.yaml \
    --dir ~/local-ai \
    --models-dir /mnt/storage/ai-models \
    --resume \
    --models qwen4-35b-a3b-fable-5-coding-distilled-gguf
```

#### 5. Checking Existing Catalog Models for Upstream Changes

```bash
# Compare remote Hugging Face file trees against local weights on disk:
./scan_hf_models.pl \
    --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --check-updates
```

#### 6. Windows Examples (PowerShell)

```powershell
# Dry-run preview of an organization's permissive models:
perl scan_hf_models.pl `
    --config ai_config.yaml `
    --author Qwen `
    --limit 30 `
    --dry-run

# Wide search saved to a staging file:
perl scan_hf_models.pl `
    --config ai_config.yaml `
    --search "Coding" `
    --search "MoE" `
    --filter "gguf" `
    --sort downloads `
    --limit 100 `
    --exclude '(?i)(70b|120b|235b|405b|671b)' `
    --tier moe `
    --out candidates.yaml

# Append a vetted model, check its size, and install it selectively:
perl scan_hf_models.pl `
    --config ai_config.yaml `
    --author banyohavlusu23 `
    --search Qwen4-35B-A3B-Fable-5-Coding-Distilled-GGUF `
    --tier moe `
    --append

perl setup_ai.pl `
    --config ai_config.yaml `
    --models-dir D:\ai-models `
    --models qwen4-35b-a3b-fable-5-coding-distilled-gguf `
    --dry-run-size

perl setup_ai.pl `
    --config ai_config.yaml `
    --dir "$env:USERPROFILE\local-ai" `
    --models-dir D:\ai-models `
    --resume `
    --models qwen4-35b-a3b-fable-5-coding-distilled-gguf

# Check existing catalog models for upstream file changes:
perl scan_hf_models.pl `
    --config ai_config.yaml `
    --models-dir D:\ai-models `
    --check-updates
```

> **Operational Notes:**
> * **Query combinations:** Repeating both `--author` and `--search` runs every `author x search` pair as a separate API call. Keep combinations modest or export `HF_TOKEN` to avoid rate limits.
> * **Narrowing GGUF quantizations:** Entries generated by `scan_hf_models.pl` inherit the global `defaults.quant_regex` in `ai_config.yaml`. Before downloading large repos with `setup_ai.pl`, add a per-model `quant_regex` (e.g., `quant_regex: "(?i)Q4_K_M\\.gguf$"`) if you do not want every quantization file in the repository pulled.
> * **Full SHA256 verification:** `--check-updates` performs a fast file-presence and byte-size diff. Run `./setup_ai.pl --verify-only` for full local SHA256 verification against Hugging Face `lfs.oid` hashes.

---

## 8. License

**SaveTheModels** is licensed under the **Apache License, Version 2.0**—see [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for details.

Third-party inference engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`), Python packages, and downloaded model weights remain subject to their respective upstream licenses.
