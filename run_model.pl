#!/usr/bin/env perl
use strict;
use warnings;
use File::Find qw(find);
use File::Spec;
use Text::ParseWords qw(shellwords);
my $llama_bin = '/home/chrisarg/local-ai/llama.cpp/build/bin/llama-server';
my $sd_bin    = '/home/chrisarg/local-ai/stable-diffusion.cpp/build/bin/sd-cli';
my $venv_py   = '/home/chrisarg/local-ai/venv/bin/python';
my %CATALOG = (
    'apex-35b-v1.0-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/apex-35b-v1.0-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/apex-35b-v1.0-mxfp4-moe-gguf/Apex-35B-V1.0.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'aquif-3-moe-17b-a2.8b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/aquif-3-moe-17b-a2.8b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/aquif-3-moe-17b-a2.8b-gguf/aquif-3-moe-17b-a2.8b.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'azno-omni-moe-5x7b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/azno-omni-moe-5x7b', 'default' => '/media/chrisarg/Storage1/ai-models/azno-omni-moe-5x7b/Azno-Omni-MoE-5x7B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'bert-base-uncased' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/bert-base-uncased', 'tier' => 'encoders' },
    'bert-large-uncased' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/bert-large-uncased', 'tier' => 'encoders' },
    'bge-m3' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/bge-m3', 'default' => '/media/chrisarg/Storage1/ai-models/bge-m3/bge-m3-q8_0.gguf', 'mmproj' => '', 'flags' => '-ngl 99 --embeddings --pooling cls' },
    'bge-reranker-v2-m3' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/bge-reranker-v2-m3', 'default' => '/media/chrisarg/Storage1/ai-models/bge-reranker-v2-m3/bge-reranker-v2-m3-Q8_0.gguf', 'mmproj' => '', 'flags' => '-ngl 99 --reranking' },
    'biobert-v1.1' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/biobert-v1.1', 'tier' => 'encoders' },
    'biomedbert-large' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/biomedbert-large', 'tier' => 'encoders' },
    'bitnet-ternary-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/bitnet-ternary-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/bitnet-ternary-moe-gguf/bitnet-2b-tq1_0.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'capek0.5-35b-a3b-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/capek0.5-35b-a3b-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/capek0.5-35b-a3b-mxfp4-moe-gguf/Capek0.5-35B-A3B.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'carnice-moe-35b-a3b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/carnice-moe-35b-a3b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/carnice-moe-35b-a3b-gguf/Carnice-MoE-35B-A3B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'carnice-qwen3.6-moe-35b-a3b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/carnice-qwen3.6-moe-35b-a3b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/carnice-qwen3.6-moe-35b-a3b-gguf/Carnice-Qwen3.6-MoE-35B-A3B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'clef-omni-apex' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/clef-omni-apex', 'default' => '/media/chrisarg/Storage1/ai-models/clef-omni-apex/clef-thinker-apex-quality.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'clover-35b-a3b-preview-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/clover-35b-a3b-preview-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/clover-35b-a3b-preview-mxfp4-moe-gguf/Clover-35B-A3B-Preview.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'deepseek-ocr' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/deepseek-ocr', 'tier' => 'ocr_py' },
    'deepseek-r1-14b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/deepseek-r1-14b', 'default' => '/media/chrisarg/Storage1/ai-models/deepseek-r1-14b/DeepSeek-R1-Distill-Qwen-14B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'f5-tts' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/f5-tts', 'tier' => 'tts_py' },
    'flint-mxfp4-moe-40b-a2.5b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/flint-mxfp4-moe-40b-a2.5b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/flint-mxfp4-moe-40b-a2.5b-gguf/flint.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'flux1-schnell' => { 'type' => 'sd_flux', 'dir' => '/media/chrisarg/Storage1/ai-models/flux1-schnell', 'default' => '/media/chrisarg/Storage1/ai-models/flux1-schnell/flux1-schnell-Q4_K_M.gguf', 'flags' => '--cfg-scale 1.0 --sampling-method euler --steps 4 -H 1024 -W 1024 --clip-on-cpu --vae-tiling', 'vae' => '/media/chrisarg/Storage1/ai-models/flux1-schnell/ae.safetensors', 'clip_l' => '/media/chrisarg/Storage1/ai-models/flux1-schnell/clip_l.safetensors', 't5xxl' => '/media/chrisarg/Storage1/ai-models/flux1-schnell/t5xxl-Q4_K_M.gguf' },
    'fx-work-1028-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/fx-work-1028-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/fx-work-1028-mxfp4-moe-gguf/Fx-Work-1028.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'gemma4-12b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/gemma4-12b', 'default' => '/media/chrisarg/Storage1/ai-models/gemma4-12b/gemma-4-12b-it-UD-Q4_K_XL.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/gemma4-12b/mmproj-BF16.gguf', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'gemma4-26b-moe' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/gemma4-26b-moe', 'default' => '/media/chrisarg/Storage1/ai-models/gemma4-26b-moe/gemma-4-26B-A4B-it-UD-Q4_K_M.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/gemma4-26b-moe/mmproj-BF16.gguf', 'flags' => '-ngl 99 -ot ".ffn_.*_exps.=CPU" -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'gemma4-e4b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/gemma4-e4b', 'default' => '/media/chrisarg/Storage1/ai-models/gemma4-e4b/gemma-4-E4B-it-UD-Q4_K_XL.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/gemma4-e4b/mmproj-BF16.gguf', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 32768' },
    'got-ocr2' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/got-ocr2', 'tier' => 'ocr_py' },
    'gpt-oss-20b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/gpt-oss-20b', 'default' => '/media/chrisarg/Storage1/ai-models/gpt-oss-20b/gpt-oss-20b-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -ot ".ffn_.*_exps.=CPU" -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'holo4-35b-a3b-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/holo4-35b-a3b-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/holo4-35b-a3b-mxfp4-moe-gguf/Holo4-35B-A3B.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'idun-5-moe-sdk-gguf' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/idun-5-moe-sdk-gguf', 'tier' => 'sweetspot' },
    'inkling-2-mini-strata' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/inkling-2-mini-strata', 'tier' => 'strata' },
    'keural-moe-pro-v1.0-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.0-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.0-gguf/Keural-MoE-Pro-v1.0.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'keural-moe-pro-v1.0-i1-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.0-i1-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.0-i1-gguf/Keural-MoE-Pro-v1.0.i1-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'keural-moe-pro-v1.1-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.1-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.1-gguf/Keural-MoE-Pro-v1.1.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'keural-moe-pro-v1.1-i1-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.1-i1-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/keural-moe-pro-v1.1-i1-gguf/Keural-MoE-Pro-v1.1.i1-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'kokoro-82m' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/kokoro-82m', 'tier' => 'tts_py' },
    'l3.1-moe-6x8b-dark-reasoning-dantes-peak-horror-r1-uncensored-36b-gguf-2' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/l3.1-moe-6x8b-dark-reasoning-dantes-peak-horror-r1-uncensored-36b-gguf-2', 'default' => '/media/chrisarg/Storage1/ai-models/l3.1-moe-6x8b-dark-reasoning-dantes-peak-horror-r1-uncensored-36b-gguf-2/L3.1-MOE-6X8B-Dark-RS-Dantes-Peak-HRR-R1-Uncen-36B-Q4_K_M-imat.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'lfm2-2.6b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/lfm2-2.6b', 'default' => '/media/chrisarg/Storage1/ai-models/lfm2-2.6b/LFM2-2.6B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -c 32768' },
    'llama.cpp-clover-moe' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/llama.cpp-clover-moe', 'tier' => 'sweetspot' },
    'llama3.1-moe-4x8b-gated-iq-multi-tier-deep-reasoning-32b-gguf-2' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/llama3.1-moe-4x8b-gated-iq-multi-tier-deep-reasoning-32b-gguf-2', 'default' => '/media/chrisarg/Storage1/ai-models/llama3.1-moe-4x8b-gated-iq-multi-tier-deep-reasoning-32b-gguf-2/Llama3.1-MOE-4X8B-Gated-IQ-Multi-Tier-Deep-Reasoning-32B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'lmf3-1.7b-coding-ultraterminal-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/lmf3-1.7b-coding-ultraterminal-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/lmf3-1.7b-coding-ultraterminal-gguf/LMF3-1.7B-Coding-UltraTerminal.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'lmf3-1.7b-coding-ultraterminal-gguf-2' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/lmf3-1.7b-coding-ultraterminal-gguf-2', 'default' => '/media/chrisarg/Storage1/ai-models/lmf3-1.7b-coding-ultraterminal-gguf-2/LFM3-1.7B-Base.F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'loggenix-moe-0.12b-a0.08b-e5-lr5e4-b4-3060-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/loggenix-moe-0.12b-a0.08b-e5-lr5e4-b4-3060-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/loggenix-moe-0.12b-a0.08b-e5-lr5e4-b4-3060-gguf/loggenix-moe-0.12B-A0.08B-e5-lr5e4-b4-3060.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'logics-swe-qwen3.6-35b-a3b-mxfp4-moe-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/logics-swe-qwen3.6-35b-a3b-mxfp4-moe-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/logics-swe-qwen3.6-35b-a3b-mxfp4-moe-gguf/Logics-SWE-Qwen3.6-35B-A3B.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'ministral3-14b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/ministral3-14b', 'default' => '/media/chrisarg/Storage1/ai-models/ministral3-14b/Ministral-3-14B-Instruct-2512-Q4_K_M.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/ministral3-14b/mmproj-BF16.gguf', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'mistral-2x24b-moe-power-devstral-magistral-reasoning-ultimate-44b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/mistral-2x24b-moe-power-devstral-magistral-reasoning-ultimate-44b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/mistral-2x24b-moe-power-devstral-magistral-reasoning-ultimate-44b-gguf/Mistral-2x24B-MOE-Power-Devstral-Magistral-Reasoning-Ultimate-44B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'mixtureofmerges-moe-2x7brp-v8-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/mixtureofmerges-moe-2x7brp-v8-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/mixtureofmerges-moe-2x7brp-v8-gguf/MixtureofMerges-MoE-2x7bRP-v8.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'modernbert-bio-large' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/modernbert-bio-large', 'tier' => 'encoders' },
    'modernbert-large' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/modernbert-large', 'tier' => 'encoders' },
    'moe-expert-datainfra-4b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/moe-expert-datainfra-4b', 'default' => '/media/chrisarg/Storage1/ai-models/moe-expert-datainfra-4b/moe-expert-datainfra-4b-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'moediet-runs' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/moediet-runs', 'default' => '/media/chrisarg/Storage1/ai-models/moediet-runs/runs/6aec8115c78863f9c63353bb/gguf/Q4_K_M/model-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'moeme-27b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/moeme-27b', 'default' => '/media/chrisarg/Storage1/ai-models/moeme-27b/moeme-27b-top12-imatrix-q4_k_m.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'moemoe-3x7b-bf16-v2-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/moemoe-3x7b-bf16-v2-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/moemoe-3x7b-bf16-v2-gguf/MOEmoe-3x7B-BF16-v2.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'moemoe-3x7b-bf16-v2-i1-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/moemoe-3x7b-bf16-v2-i1-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/moemoe-3x7b-bf16-v2-i1-gguf/MOEmoe-3x7B-BF16-v2.i1-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'nanbeige4.3-33b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/nanbeige4.3-33b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/nanbeige4.3-33b-gguf/Nanbeige4.3-33B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'olmocr-2-7b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/olmocr-2-7b', 'default' => '/media/chrisarg/Storage1/ai-models/olmocr-2-7b/olmOCR-2-7B-1025-Q4_K_M.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/olmocr-2-7b/mmproj-olmOCR-2-7B-1025-F16.gguf', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'ornith-1.5-122b-mxfp4-moe-mtp-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/ornith-1.5-122b-mxfp4-moe-mtp-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/ornith-1.5-122b-mxfp4-moe-mtp-gguf/Ornith-1.5-122B.MXFP4_MOE.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'orpheus-tts-3b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/orpheus-tts-3b', 'default' => '/media/chrisarg/Storage1/ai-models/orpheus-tts-3b/orpheus-3b-0.1-ft-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -c 8192' },
    'phi4-14b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/phi4-14b', 'default' => '/media/chrisarg/Storage1/ai-models/phi4-14b/phi-4-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'qwen-moe-stream' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen-moe-stream', 'default' => '/media/chrisarg/Storage1/ai-models/qwen-moe-stream/Qwen3-4B-MoE8-exact-f16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen2.5-0.5b-moe-a0.3b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen2.5-0.5b-moe-a0.3b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen2.5-0.5b-moe-a0.3b-gguf/Qwen2.5-0.5B-MoE-A0.3B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen2.5-1.5b-moe-a0.9b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen2.5-1.5b-moe-a0.9b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen2.5-1.5b-moe-a0.9b-gguf/Qwen2.5-1.5B-MoE-A0.9B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen25-coder-14b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen25-coder-14b', 'default' => '/media/chrisarg/Storage1/ai-models/qwen25-coder-14b/Qwen2.5-Coder-14B-Instruct-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'qwen25-vl-7b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen25-vl-7b', 'default' => '/media/chrisarg/Storage1/ai-models/qwen25-vl-7b/Qwen2.5-VL-7B-Instruct-Q4_K_M.gguf', 'mmproj' => '/media/chrisarg/Storage1/ai-models/qwen25-vl-7b/mmproj-BF16.gguf', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'qwen3-0.6b-moe-a0.5b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-0.6b-moe-a0.5b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-0.6b-moe-a0.5b-gguf/Qwen3-0.6B-MoE-A0.5B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3-14b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-14b', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-14b/Qwen3-14B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'qwen3-30b-moe' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-30b-moe', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-30b-moe/Qwen3-30B-A3B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -ot ".ffn_.*_exps.=CPU" -fa on -ctk q8_0 -ctv q8_0 -c 16384' },
    'qwen3-8b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-8b', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-8b/Qwen3-8B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 32768' },
    'qwen3-embedding-0.6b-vl' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-embedding-0.6b-vl', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-embedding-0.6b-vl/qwen3-embedding-0.6b-q8_0.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3-vl-reranker-8b-q8_0-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3-vl-reranker-8b-q8_0-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3-vl-reranker-8b-q8_0-gguf/Qwen3-VL-Reranker-8B.Q8_0.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.5-0.8b-moe-a0.6b' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.5-0.8b-moe-a0.6b', 'tier' => 'sweetspot' },
    'qwen3.5-0.8b-moe-a0.6b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.5-0.8b-moe-a0.6b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.5-0.8b-moe-a0.6b-gguf/Qwen3.5-0.8B-MoE-A0.6B-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.6-35b-a3b-coding-reap25-healed-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-coding-reap25-healed-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-coding-reap25-healed-gguf/qwen36-reap25-healed-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.6-35b-a3b-coding-reap50-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-coding-reap50-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-coding-reap50-gguf/qwen36-reap50-Q4_K_M-imat.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.6-35b-a3b-moegraded' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-moegraded', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-a3b-moegraded/Qwen3.6-35B-A3B-MoEGraded-Balanced.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.6-35b-v2-moe-ablit-heretic-uncensor-hermes-mtp-vision-ft-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-v2-moe-ablit-heretic-uncensor-hermes-mtp-vision-ft-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.6-35b-v2-moe-ablit-heretic-uncensor-hermes-mtp-vision-ft-gguf/Qwen3.6-35B-v2-MoE-Ablit-Heretic-Uncensor-Hermes-MTP-Vision-FT.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.6-moe-frontier-cpu' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.6-moe-frontier-cpu', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.6-moe-frontier-cpu/Chronos-12x-Leaks-Vision-35B-A3B-MTP.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.8-27b-fable-5-coding-distilled-i1-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.8-27b-fable-5-coding-distilled-i1-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.8-27b-fable-5-coding-distilled-i1-gguf/Qwen3.8-27B-Fable-5-Coding-Distilled.i1-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.8-whittle-moe-27b-a17.8b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.8-whittle-moe-27b-a17.8b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.8-whittle-moe-27b-a17.8b-gguf/Qwen3.8-Whittle-MoE-27B-A17.8B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen3.8-whittle-moe-27b-a17.8b-gguf-2' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen3.8-whittle-moe-27b-a17.8b-gguf-2', 'default' => '/media/chrisarg/Storage1/ai-models/qwen3.8-whittle-moe-27b-a17.8b-gguf-2/Whittle-MoE-27B-A18B-v2.2.1-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen35-9b' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen35-9b', 'default' => '/media/chrisarg/Storage1/ai-models/qwen35-9b/Qwen3.5-9B-Q6_K.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 32768' },
    'qwen35b-a4b-moexpmixedquant' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen35b-a4b-moexpmixedquant', 'default' => '/media/chrisarg/Storage1/ai-models/qwen35b-a4b-moexpmixedquant/Qwen3.6-35B-A3B-mixed-expert.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-deepseek-v4.1-flash-coding-distilled-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-deepseek-v4.1-flash-coding-distilled-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-deepseek-v4.1-flash-coding-distilled-gguf/Qwen4-35B-A3B-DeepSeek-V4.1-Flash-Coding-Distilled-GGUF-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-fable-5-coding-distilled-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-fable-5-coding-distilled-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-fable-5-coding-distilled-gguf/Qwen4-35B-A3B-Fable-5-Coding-Distilled-GGUF-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-glm-5.2-coding-distilled-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-glm-5.2-coding-distilled-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-glm-5.2-coding-distilled-gguf/Qwen4-35B-A3B-GLM-5.2-Coding-Distilled-GGUF-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-ja-coding-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-ja-coding-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-ja-coding-gguf/UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-kimi-k3-coding-distilled-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-kimi-k3-coding-distilled-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-kimi-k3-coding-distilled-gguf/Qwen4-35B-A3B-Kimi-K3-Coding-Distilled-GGUF-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'qwen4-35b-a3b-strata' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/qwen4-35b-a3b-strata', 'tier' => 'strata' },
    'qwopus-moe-35b-a3b-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/qwopus-moe-35b-a3b-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/qwopus-moe-35b-a3b-gguf/Qwopus-MoE-35B-A3B.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sage-a1.5-mxfp4-moe-mtp-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sage-a1.5-mxfp4-moe-mtp-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sage-a1.5-mxfp4-moe-mtp-gguf/Sage-A1.5.BF16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-1.5m-crispembed-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-1.5m-crispembed-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-1.5m-crispembed-gguf/moedern-1.5m-text-f32.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-1.5m-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-1.5m-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-1.5m-gguf/SauerkrautLM-MoEdernColBERT-1.5M-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-115m-crispembed-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-115m-crispembed-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-115m-crispembed-gguf/moedern-115m-text-f32.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-115m-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-115m-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-115m-gguf/SauerkrautLM-MoEdernColBERT-115M-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-27m-crispembed-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-27m-crispembed-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-27m-crispembed-gguf/moedern-27m-text-f32.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'sauerkrautlm-moederncolbert-27m-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-27m-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/sauerkrautlm-moederncolbert-27m-gguf/SauerkrautLM-MoEdernColBERT-27M-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'scibert' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/scibert', 'tier' => 'encoders' },
    'sdxl-base' => { 'type' => 'sd_single', 'default' => '/media/chrisarg/Storage1/ai-models/sdxl-base/sd_xl_base_1.0.safetensors', 'flags' => '--cfg-scale 7.0 --sampling-method euler_a --steps 25 -H 1024 -W 1024 --vae-tiling' },
    'tinybrainbot-360m-a75m-v4.1-moe-base' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-base', 'default' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-base/tinybrainbot-360m-a75m-v4.1-moe-base-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'tinybrainbot-360m-a75m-v4.1-moe-base-gguf' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-base-gguf', 'default' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-base-gguf/tinybrainbot-360m-a75m-v4.1-moe-base.Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'tinybrainbot-360m-a75m-v4.1-moe-instruct' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-instruct', 'default' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-360m-a75m-v4.1-moe-instruct/tinybrainbot-360m-a75m-v4.1-moe-instruct-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'tinybrainbot-61m-a10m-v4.1-moe-base' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-61m-a10m-v4.1-moe-base', 'default' => '/media/chrisarg/Storage1/ai-models/tinybrainbot-61m-a10m-v4.1-moe-base/tinybrainbot-61m-a10m-v4.1-moe-base-F16.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
    'wan2.1-t2v-1.3b' => { 'type' => 'python', 'default' => '/media/chrisarg/Storage1/ai-models/wan2.1-t2v-1.3b', 'tier' => 'video' },
    'whittle-next-moe-test' => { 'type' => 'llm', 'dir' => '/media/chrisarg/Storage1/ai-models/whittle-next-moe-test', 'default' => '/media/chrisarg/Storage1/ai-models/whittle-next-moe-test/whittle-next-moe-kd-k104-Q4_K_M.gguf', 'mmproj' => '', 'flags' => '-ngl 99 -fa on' },
);

sub launch {
    my (@cmd) = @_;
    die "Empty launch command\n" unless @cmd;
    if ($^O eq 'MSWin32') {
        my $rc = system({ $cmd[0] } @cmd);
        die "launch failed: $!\n" if $rc < 0;
        exit($rc >> 8);
    }
    exec({ $cmd[0] } @cmd) or die "exec failed: $!\n";
}

sub print_usage {
    my $fh = $_[0] || *STDOUT;
    print $fh "Usage:\n"
      . "  $0 --help | -h\n"
      . "  $0 <llm_id> [--quant PATTERN] [extra llama-server args...]\n"
      . "  $0 <image_id> [--quant PATTERN] \"prompt\" [output.png] [extra sd-cli args...]\n"
      . "  $0 <python_id>\n\n", <<'HELP';
Parameters:
  <id>               Model ID from the installed catalog below.
  --quant PATTERN    Case-insensitive substring used to pick an alternate
                     downloaded GGUF (e.g., Q8_0, Q6_K, UD-Q4_K_XL) instead
                     of the model's default_quant. Applies to LLM and FLUX.
  "prompt"           Text prompt for image generation (sd_flux / sd_single).
  [output.png]       Output PNG path (default: <id>_out.png).
  [extra args...]    Any trailing flags are forwarded verbatim to llama-server
                     (e.g., -c 32768 -ngl 40) or sd-cli (e.g., --steps 8).
  -h, --help         Show this help message and exit.

Environment Variables:
  HOST                      Bind address for llama-server (default: 127.0.0.1;
                            set HOST=0.0.0.0 to expose on LAN).
  PORT                      HTTP port for llama-server (default: 8080).
  CUDA_VISIBLE_DEVICES      Select NVIDIA GPU index(es) (e.g., 0 or 0,1).
  GGML_VK_VISIBLE_DEVICES   Select Vulkan GPU index(es) for Vulkan builds.
  HIP_VISIBLE_DEVICES       Select AMD ROCm GPU index(es) for HIP builds.

Installed Models:
HELP
    if (%CATALOG) {
        printf $fh "  %-24s (%s)\n", $_, $CATALOG{$_}{type} for sort keys %CATALOG;
    } else {
        print $fh "  (none — re-run setup_ai.pl without --skip-models)\n";
    }
}

sub pick_quant {
    my ($dir, $pattern, $fallback) = @_;
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    find(sub {
        return unless !-l $_ && -f _ && /\.gguf$/i && $_ !~ /mmproj/i;
        push @hits, File::Spec->canonpath($File::Find::name)
          if $File::Find::name =~ /\Q$pattern\E/i;
    }, $dir);
    return (sort @hits)[0] if @hits;
    die "No GGUF matching '$pattern' found in $dir\n";
}

if (!@ARGV) {
    print_usage(*STDERR);
    exit 2;
}
if ($ARGV[0] eq '-h' || $ARGV[0] eq '--help') {
    print_usage(*STDOUT);
    exit 0;
}

my $id = shift @ARGV;
my $m  = $CATALOG{$id};
if (!$m) {
    warn "Unknown model '$id'.\n\n";
    print_usage(*STDERR);
    exit 2;
}

my $quant_opt = '';
if (@ARGV && $ARGV[0] =~ /^--quant=(.+)$/) {
    $quant_opt = $1;
    shift @ARGV;
} elsif (@ARGV >= 2 && $ARGV[0] eq '--quant') {
    shift @ARGV;
    $quant_opt = shift @ARGV;
}

my @base_flags = shellwords($m->{flags} // '');

if ($m->{type} eq 'llm') {
    my $gguf = pick_quant($m->{dir}, $quant_opt, $m->{default});
    my $host = (defined $ENV{HOST} && length $ENV{HOST}) ? $ENV{HOST} : '127.0.0.1';
    die "Invalid HOST '$host'\n" if $host =~ /[\s\x00-\x1f\x7f]/ || $host =~ /^-/;
    my $port = (defined $ENV{PORT} && length $ENV{PORT}) ? $ENV{PORT} : 8080;
    die "Invalid PORT '$port' (expected 1-65535)\n"
      unless $port =~ /^\d+$/ && $port >= 1 && $port <= 65535;
    my @cmd  = ($llama_bin, '-m', $gguf, @base_flags, '--host', $host, '--port', $port);
    push @cmd, ('--mmproj', $m->{mmproj}) if $m->{mmproj};
    push @cmd, @ARGV;
    print "==> Launching $id ($gguf) on http://$host:$port\n";
    launch(@cmd);
}
elsif ($m->{type} eq 'sd_flux' || $m->{type} eq 'sd_single') {
    my $is_flux = $m->{type} eq 'sd_flux';
    my @m_args  = $is_flux
      ? ('--diffusion-model', pick_quant($m->{dir}, $quant_opt, $m->{default}),
         '--vae', $m->{vae}, '--clip_l', $m->{clip_l}, '--t5xxl', $m->{t5xxl})
      : ('-m', $m->{default});
    my $prompt = shift @ARGV;
    die "Usage: $0 $id " . ($is_flux ? "[--quant Q8_0] " : "") . "\"prompt\" [output.png] [extra sd-cli args...]\n"
      unless defined $prompt && length $prompt;
    my $out = (@ARGV && defined $ARGV[0] && length $ARGV[0] && $ARGV[0] !~ /^-/)
      ? shift @ARGV
      : "${id}_out.png";
    launch($sd_bin, @m_args, @base_flags, '-p', $prompt, '-o', $out, @ARGV);
}
elsif ($m->{type} eq 'python') {
    print "Model path: $m->{default}\nPython env: $venv_py\n";
}
