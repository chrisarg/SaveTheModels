#!/usr/bin/env perl
# Copyright 2026 Christos Argyropoulos
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

use strict;
use warnings;
use Config         qw(%Config);
use Cwd            qw(realpath);
use Digest::SHA    ();
use Errno          qw(EWOULDBLOCK EAGAIN);
use Fcntl          qw(:flock O_CREAT O_RDWR);
use File::Basename qw(dirname basename);
use File::Path     qw(make_path);
use File::Spec;
use File::Temp   qw(tempfile);
use Getopt::Long qw(GetOptions);
use IO::Select;
use JSON::PP    qw(decode_json encode_json);
use POSIX       qw(:sys_wait_h _exit);
use Time::HiRes qw(time sleep);
use YAML::Tiny;

=for portability
SaveTheModels separates minimum weights-archival dependencies (Perl 5 core
modules, YAML::Tiny, and external curl) from optional local-execution
toolchains (git, cmake, C/C++ compilers, GPU SDKs, and Python 3). Platform
quirks across Linux, macOS (darwin), BSD, and Windows (MSWin32) are confined
to $IS_WIN, $CAN_FORK ($Config{d_fork} excludes emulated Win32 ithreads
pseudo-fork), and $EXE ($Config{_exe} for '.exe' suffix probing).

=cut

my $IS_WIN       = ( $^O eq 'MSWin32' )            ? 1 : 0;
my $CAN_FORK     = ( !$IS_WIN && $Config{d_fork} ) ? 1 : 0;   # Native fork only
my $EXE          = $Config{_exe} // '';                       # '.exe' on Win32
my @STAT_KEYS    = qw(size mtime ctime ino);                  # Ledger stat sig
my @CATALOG_KEYS = qw(type dir default mmproj flags vae clip_l t5xxl tier);
my %HF_TREE_CACHE;    # Memoized "$repo\0$rev" -> \@files recursive tree cache

#=============================================================================
# SUBROUTINE: home_dir
# PURPOSE:    Resolve the current user's home directory across POSIX and
#             Windows environments with a safe '.' fallback.
# ARGS:       None.
# RETURNS:    Non-empty directory path string.
# THROWS:     None.
# SIDE FX:    Reads %ENV (HOME, USERPROFILE, HOMEDRIVE, HOMEPATH).
#=============================================================================
sub home_dir {

    # Check POSIX HOME first, then Windows profile variables, then '.'
    return
         $ENV{HOME}
      || $ENV{USERPROFILE}
      || (
        $ENV{HOMEDRIVE} && $ENV{HOMEPATH}
        ? "$ENV{HOMEDRIVE}$ENV{HOMEPATH}"
        : '.'
      );
}

#=============================================================================
# SUBROUTINE: is_exe
# PURPOSE:    Test whether a path is an existing regular executable binary.
# ARGS:       $p (scalar string) - Candidate filesystem path.
# RETURNS:    1 if $p is a regular executable file; 0 otherwise.
# THROWS:     None.
# SIDE FX:    Performs stat() on $p.
#=============================================================================
sub is_exe {
    my ($p) = @_;

    # Windows lacks POSIX mode bits; -x _ reuses the stat buffer from -f $p
    return defined($p) && -f $p && ( $IS_WIN || -x _ ) ? 1 : 0;
}

#=============================================================================
# SUBROUTINE: ansi_ok
# PURPOSE:    Determine whether STDOUT is an interactive terminal capable of
#             rendering ANSI cursor-movement and erase sequences.
# ARGS:       None.
# RETURNS:    1 if STDOUT is an ANSI-capable TTY; 0 otherwise.
# THROWS:     None.
# SIDE FX:    Checks -t STDOUT, %ENV, and optional Win32::Console::ANSI.
#=============================================================================
sub ansi_ok {
    return 0 unless -t STDOUT;
    return 1 unless $IS_WIN;

    # Modern Windows Terminal / ConPTY / ANSICON sessions support VT sequences;
    # legacy conhost falls back to loading Win32::Console::ANSI if installed.
    return 1
      if $ENV{WT_SESSION}
      || $ENV{TERM_PROGRAM}
      || $ENV{ANSICON}
      || $ENV{TERM};
    return eval { require Win32::Console::ANSI; 1 } ? 1 : 0;
}

=for security
Subprocess execution throughout setup_ai.pl is strictly shell-free so URLs
containing '&', user regexes, and YAML parameters can never be parsed by
/bin/sh or cmd.exe. On Windows, has_tool() probes only native PE extensions
(.EXE, .COM) and explicitly skips .bat/.cmd wrappers that would invoke
cmd.exe. On POSIX, capture_cmd() pairs pipe() + fork() with indirect-object
exec { $exe } $exe, @args and redirects STDERR inside the child process only,
leaving the parent's file descriptors untouched; on non-forking Windows, it
validates arguments against NUL/CR/LF injection and saves/restores STDERR
around list-form open '-|'.

=cut

#=============================================================================
# SUBROUTINE: has_tool
# PURPOSE:    Locate a native executable directly or via PATH while rejecting
#             Windows batch shims.
# ARGS:       $name (scalar string) - Executable name or path.
# RETURNS:    Resolved executable path string if found; undef otherwise.
# THROWS:     None.
# SIDE FX:    Scans File::Spec->path() directories with stat probes.
#=============================================================================
sub has_tool {
    my ($name) = @_;
    return undef unless defined $name && length $name;

    # Probe explicit path directly, or search each non-empty PATH directory
    my @exts = $IS_WIN ? ( '', '.EXE', '.COM' ) : ('');
    my @bases =
        ( File::Spec->file_name_is_absolute($name) || $name =~ m{[\\/]} )
      ? ($name)
      : map { File::Spec->catfile( $_, $name ) }
      grep { defined && length } File::Spec->path();
    for my $b (@bases) {
        for my $ext (@exts) {
            my $p = "$b$ext";

            # DEFENSIVE: Exclude .bat/.cmd shims on Windows so cmd.exe never
            # intercepts '&' or '%' inside Hugging Face URLs or flags.
            next      if $IS_WIN && $p =~ /\.(?:bat|cmd)$/i;
            return $p if is_exe($p);
        }
    }
    return undef;
}

#=============================================================================
# SUBROUTINE: capture_cmd
# PURPOSE:    Execute an external binary without a shell, optionally silencing
#             its STDERR, and return captured STDOUT on exit status 0.
# ARGS:       $hide_err (boolean) - Redirect child STDERR to devnull if true.
#             @cmd                - Executable name/path and literal arguments.
# RETURNS:    Captured STDOUT string on exit 0; undef on missing binary, spawn
#             error, or non-zero exit status.
# THROWS:     None (POSIX child calls POSIX::_exit(127) on dup/exec failure).
# SIDE FX:    Spawns child process; leaves child wait status in $?.
#=============================================================================
sub capture_cmd {
    my ( $hide_err, @cmd ) = @_;
    return undef unless @cmd;
    my $exe  = has_tool( $cmd[0] ) or return undef;
    my @args = @cmd[ 1 .. $#cmd ];

    # POSIX path: fork + child-local STDERR redirection + shell-free execvp
    if ($CAN_FORK) {
        pipe( my $rfh, my $wfh ) or return undef;
        my $pid = fork();
        if ( !defined $pid ) {
            close $rfh;
            close $wfh;
            return undef;
        }
        if ( $pid == 0 ) {
            close $rfh;
            open STDOUT, '>&', $wfh or _exit(127);
            close $wfh;
            if ($hide_err) {
                open STDERR, '>', File::Spec->devnull() or _exit(127);
            }
            exec {$exe} $exe, @args or _exit(127);    # Skip /bin/sh and END{}
        }
        close $wfh;
        local $/;                                     # Slurp full child output
        my $out = <$rfh>;
        close $rfh;
        waitpid( $pid, 0 );
        return ( $? == 0 ) ? ( $out // '' ) : undef;
    }

    # Non-forking fallback (MSWin32): guard CRT argv against NUL/CR/LF bytes
    for my $a ( $exe, @args ) {
        return undef if !defined($a) || $a =~ /[\x00\r\n]/;
    }
    my $saved_err;
    if ( $hide_err && open $saved_err, '>&', \*STDERR ) {
        open STDERR, '>', File::Spec->devnull();
    }
    my ( $out, $ok, $rc ) = ( undef, 0, -1 );
    if ( open my $fh, '-|', $exe, @args ) {
        local $/;
        $out = <$fh>;
        $ok  = close($fh);
        $rc  = $?;
    }
    if ($saved_err) {
        open STDERR, '>&', $saved_err;
        close $saved_err;
    }
    $? = $rc;    # Restore child wait status after STDERR cleanup
    return $ok ? ( $out // '' ) : undef;
}

#=============================================================================
# SUBROUTINE: detect_jobs
# PURPOSE:    Auto-detect online logical CPU core count across Windows, Linux,
#             macOS, and BSD for 'cmake --build -j'.
# ARGS:       None.
# RETURNS:    Positive integer core count (falls back to 4 if undetermined).
# THROWS:     None.
# SIDE FX:    Reads $ENV{NUMBER_OF_PROCESSORS} or probes nproc/getconf/sysctl.
#=============================================================================
sub detect_jobs {
    return $1
      if ( $ENV{NUMBER_OF_PROCESSORS} // '' ) =~ /^(\d+)$/ && $1 > 0;
    if ( !$IS_WIN ) {
        for my $cmd (
            ['nproc'],
            [ 'getconf', '_NPROCESSORS_ONLN' ],
            [ 'sysctl',  '-n', 'hw.ncpu' ],
          )
        {
            my $out = capture_cmd( 1, @$cmd );
            return $1 if defined $out && $out =~ /(\d+)/ && $1 > 0;
        }
    }
    return 4;
}

# Default CLI option state prior to GetOptions parsing
my $config_file = 'ai_config.yaml';
my $base_dir    = File::Spec->catdir( home_dir(), 'local-ai' );
my $models_dir  = '';
my $tiers_opt   = 'all';
my $models_opt  = '';
my ( $skip_build, $skip_python, $skip_models, $resume ) = ( 0, 0, 0, 0 );
my ( $list_only, $dry_run_size, $verify_only, $fail_fast, $help ) =
  ( 0, 0, 0, 0, 0 );
my $verify       = 1;
my $progress     = ansi_ok();
my $parallel     = 1;
my $jobs         = detect_jobs();
my $retries      = 5;
my $retry_passes = 2;
my $retry_wait   = 30;
my $timeout      = 120;

#=============================================================================
# SUBROUTINE: print_help
# PURPOSE:    Print full CLI usage, parameter reference, and workflow examples.
# ARGS:       $fh (filehandle/glob, optional) - Output stream; defaults to
#             *STDOUT.
# RETURNS:    Return value of print().
# THROWS:     None.
# SIDE FX:    Writes usage documentation to $fh.
#=============================================================================
sub print_help {
    my $fh = $_[0] || *STDOUT;
    print $fh "Usage: $0 [OPTIONS]\n", <<'END_HELP';

Table-driven setup script that builds C/C++ inference engines (llama.cpp,
whisper.cpp, stable-diffusion.cpp), provisions a Python venv, downloads and
SHA256-verifies model weights (including hf_snapshot repos via resumable curl
with .part atomic staging), and generates the run_model.pl launcher.

Stage 1 (C/C++ engine builds) and Stage 2 (Python venv provisioning) are
non-fatal by default: if build tools or Python are missing or fail, setup_ai.pl
warns, skips generating run_model.pl, still downloads and verifies model
weights, and exits with status 1 (unless --fail-fast is set).

Configuration & Paths:
  --config FILE       Path to YAML configuration file (default: ai_config.yaml).
  --dir PATH          Base install directory for compiled engines, Python venv,
                      and run_model.pl (default: ~/local-ai).
  --models-dir PATH   Storage directory for downloaded model weights
                      (default: <--dir>/models). Protected by an exclusive
                      .setup_ai.lock file to prevent concurrent runs.

Model Selection:
  --tiers LIST        Comma-separated tiers from ai_config.yaml to process
                      (default: all). Example: sweetspot,fast,moe,encoders,rag
  --models LIST       Comma-separated model IDs to process; overrides --tiers.
                      Example: qwen3-14b,flux1-schnell,bge-m3

Inspection & Auditing (no builds or downloads performed):
  --list              Print a table of selected models (ID, tier, kind, source)
                      and exit.
  --dry-run-size      Query exact file counts and byte sizes via the Hugging
                      Face API and HTTP HEAD requests, then exit.
  --verify-only       Audit already-downloaded hf_gguf, sd_flux (including aux
                      weights), sd_single, and hf_snapshot files against
                      Hugging Face lfs.oid SHA256 hashes and sizes
                      (PASS/FAIL/MISSING/NO_HASH), bypassing the local hash
                      cache. Exits non-zero on failure.

Build, Download & Resilience Controls:
  --jobs N            Parallel compiler jobs passed to `cmake --build -j N`
                      (default: detected CPU cores, fallback 4).
  --parallel N        Number of concurrent worker processes for curl downloads
                      and SHA256 verification on POSIX (default: 1; runs
                      serially on platforms without native fork).
  --progress          Show live multi-line progress bars (overall + all active
                      parallel workers). Enabled automatically on a TTY.
  --no-progress       Disable live ANSI progress bars (plain log lines only).
  --retries N         Maximum inline retry attempts with exponential backoff
                      (capped at 60s) per API request or file download
                      (default: 5).
  --retry-passes N    Number of automatic end-of-batch retry passes for any
                      failed files or API resolutions (default: 2; set 0 to
                      disable). Runs at max 2 workers.
  --retry-wait SEC    Cooldown wait in seconds before each end-of-batch retry
                      pass (default: 30).
  --timeout SEC       Transfer/stall timeout in seconds for curl (--speed-time
                      / API --max-time) (default: 120).
  --fail-fast         Abort immediately on the first failed environment stage
                      (C/C++ build or Python venv) or failed model/file instead
                      of continuing through remaining stages and retry passes.
  --verify            Enable SHA256 checksum verification against HF lfs.oid
                      during downloads (default: enabled). Caches verified
                      stat+SHA256 records in <--models-dir>/.verified_hashes.json
                      to fast-skip unchanged files on subsequent runs.
  --no-verify         Disable SHA256 verification during downloads.

Recovery & Stage Skipping:
  --resume            Safe recovery mode: skips already-built C/C++ engines and
                      an already-provisioned Python venv without deleting them,
                      fast-skips cached verified files, resumes incomplete .part
                      downloads, and generates/updates run_model.pl once
                      environment stages succeed.
  --skip-build        Skip cloning/updating and compiling C/C++ infra repos
                      (no warnings if git/cmake/nvcc are absent).
  --skip-python       Skip creating/updating the Python venv and pip installs
                      (no warnings if Python 3 is absent; hf_snapshot downloads
                      still run via curl).
  --skip-models       Skip downloading model weights (preserves an existing
                      run_model.pl, or generates it from .installed_catalog.json
                      once environment stages succeed).
  -h, --help          Show this help message and exit.

Environment Variables:
  HF_TOKEN            Optional Hugging Face Bearer token (gated repos / higher
                      API rate limits).

Examples:
  # Preview catalog and check exact download sizes before pulling:
  ./setup_ai.pl --list
  ./setup_ai.pl --tiers sweetspot,encoders --dry-run-size

  # Download and SHA256-verify model weights only (requires only perl, YAML::Tiny, curl):
  ./setup_ai.pl --models-dir /mnt/storage/ai-models \
      --skip-build --skip-python --parallel 4

  # Full build (NVMe) + parallel download with live progress bars:
  ./setup_ai.pl --dir ~/local-ai --models-dir /mnt/storage/ai-models --parallel 4

  # Recover after an interrupted run without rebuilding engines or venv:
  ./setup_ai.pl --dir ~/local-ai --models-dir /mnt/storage/ai-models \
      --resume --parallel 4

  # Finish environment setup and generate run_model.pl after a weights-only or
  # failed-environment run (without re-downloading weights):
  ./setup_ai.pl --dir ~/local-ai --models-dir /mnt/storage/ai-models \
      --resume --skip-models

  # Verify integrity of all local Hugging Face weights (GGUF + snapshots):
  ./setup_ai.pl --models-dir /mnt/storage/ai-models --verify-only
END_HELP
}

GetOptions(
    'config=s'       => \$config_file,
    'dir=s'          => \$base_dir,
    'models-dir=s'   => \$models_dir,
    'tiers=s'        => \$tiers_opt,
    'models=s'       => \$models_opt,
    'skip-build'     => \$skip_build,
    'skip-python'    => \$skip_python,
    'skip-models'    => \$skip_models,
    'resume'         => \$resume,
    'list'           => \$list_only,
    'dry-run-size'   => \$dry_run_size,
    'verify-only'    => \$verify_only,
    'verify!'        => \$verify,
    'progress!'      => \$progress,
    'parallel=i'     => \$parallel,
    'jobs=i'         => \$jobs,
    'retries=i'      => \$retries,
    'retry-passes=i' => \$retry_passes,
    'retry-wait=i'   => \$retry_wait,
    'timeout=i'      => \$timeout,
    'fail-fast'      => \$fail_fast,
    'help|h'         => \$help,
  )
  or do {
    print_help(*STDERR);
    exit 2;
  };

if ($help) {
    print_help(*STDOUT);
    exit 0;
}

# DEFENSIVE: Clamp concurrency, retry, and timeout parameters so zero/negative
# CLI inputs cannot disable curl stall detection (--speed-time 0) or deadlock.
$parallel     = 1  if $parallel < 1;
$jobs         = 1  if $jobs < 1;
$retries      = 1  if $retries < 1;
$retry_passes = 0  if $retry_passes < 0;
$retry_wait   = 0  if $retry_wait < 0;
$timeout      = 10 if $timeout < 10;

# Load and validate top-level schema of ai_config.yaml
my $yaml = YAML::Tiny->read($config_file)
  or die "ERROR: Cannot read '$config_file': " . YAML::Tiny->errstr . "\n";
my $cfg = $yaml->[0];
die "ERROR: '$config_file' root must be a YAML mapping.\n"
  unless ref($cfg) eq 'HASH';
die "ERROR: '$config_file' 'infra' must be a YAML list.\n"
  if defined $cfg->{infra} && ref( $cfg->{infra} ) ne 'ARRAY';
die "ERROR: '$config_file' 'models' must be a YAML list.\n"
  if defined $cfg->{models} && ref( $cfg->{models} ) ne 'ARRAY';
die "ERROR: '$config_file' 'python' must be a YAML mapping.\n"
  if defined $cfg->{python} && ref( $cfg->{python} ) ne 'HASH';

my $defaults = ref( $cfg->{defaults} ) eq 'HASH' ? $cfg->{defaults} : {};
my @INFRA    = grep { ref($_) eq 'HASH' } @{ $cfg->{infra}  || [] };
my @MODELS   = grep { ref($_) eq 'HASH' } @{ $cfg->{models} || [] };
my $py_cfg   = $cfg->{python} || {};

# Canonicalize target directories and build model/tier selection lookup tables
$base_dir   = File::Spec->canonpath($base_dir);
$models_dir = File::Spec->canonpath( $models_dir
      || File::Spec->catdir( $base_dir, 'models' ) );
my $venv_dir = File::Spec->catdir( $base_dir, 'venv' );
my $models_lock_fh;

my %want_tier  = map { $_ => 1 } split /,/, $tiers_opt;
my %want_model = map { $_ => 1 } grep { length } split /,/, $models_opt;

#=============================================================================
# SUBROUTINE: is_selected
# PURPOSE:    Test whether a catalog model entry matches the active --models
#             override or --tiers filter.
# ARGS:       $m (hashref) - Model entry from ai_config.yaml.
# RETURNS:    True if selected for processing; false/undef otherwise.
# THROWS:     None.
# SIDE FX:    Reads package-scoped %want_model and %want_tier.
#=============================================================================
sub is_selected {
    my ($m) = @_;

    # Explicit --models list takes strict precedence over --tiers
    return %want_model
      ? $want_model{ $m->{id} }
      : ( $want_tier{all} || $want_tier{ $m->{tier} } );
}

# Fast read-only --list exit path (requires no external tools or network)
if ($list_only) {
    printf "%-22s %-11s %-12s %s\n", "ID",     "TIER",   "KIND",   "SOURCE";
    printf "%-22s %-11s %-12s %s\n", "-" x 22, "-" x 11, "-" x 12, "-" x 45;
    for my $m ( grep { is_selected($_) } @MODELS ) {
        printf "%-22s %-11s %-12s %s\n", $m->{id}, $m->{tier}, $m->{kind},
          ( $m->{repo} // $m->{model_url} // $m->{model} );
    }
    exit 0;
}

#=============================================================================
# SUBROUTINE: sanitize_print
# PURPOSE:    Strip ASCII C0 control characters and DEL from untrusted strings
#             before printing to terminals or logs.
# ARGS:       $s (scalar string, optional) - Raw text; defaults to ''.
# RETURNS:    Sanitized string with bytes 0x00..0x1F and 0x7F removed.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub sanitize_print {
    my $s = $_[0] // '';

    # DEFENSIVE: Block ANSI escape injection (\x1b) and CR/LF log spoofing
    $s =~ s/[\x00-\x1f\x7f]//g;
    return $s;
}

#=============================================================================
# SUBROUTINE: compile_re
# PURPOSE:    Precompile a YAML-supplied regex with a 512-character safety cap
#             and sanitized error reporting.
# ARGS:       $label (scalar string) - Field name for error messages.
#             $pat   (scalar string) - Regex pattern string (empty allowed).
# RETURNS:    Compiled Regexp (qr//) reference, or undef if $pat is empty.
# THROWS:     Dies if $pat exceeds 512 chars or fails regex compilation.
# SIDE FX:    None.
#=============================================================================
sub compile_re {
    my ( $label, $pat ) = @_;
    return undef unless defined $pat && length $pat;

    # DEFENSIVE: Bound regex length and localize $@ so untrusted patterns
    # cannot trigger pathological compile blowups or clobber outer $@.
    die "ERROR: $label regex exceeds 512 characters.\n" if length($pat) > 512;
    local $@;
    my $qr = eval { qr/$pat/ }
      or die "ERROR: Invalid $label regex '" . sanitize_print($pat) . "': $@";
    return $qr;
}

#=============================================================================
# SUBROUTINE: safe_repo
# PURPOSE:    Validate that a Hugging Face repository identifier is a strict
#             two-segment 'org/name' slug free of '.' or '..' traversal.
# ARGS:       $repo (scalar) - Candidate repository slug.
# RETURNS:    1 if valid; 0 otherwise.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub safe_repo {
    my ($repo) = @_;
    return 0 unless defined $repo && !ref($repo);
    return 0 unless $repo =~ m{^([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$};
    my ( $org, $name ) = ( $1, $2 );

    # DEFENSIVE: Reject '.' and '..' segments that otherwise match [._-]+
    return 0 if $org =~ /^\.{1,2}$/ || $name =~ /^\.{1,2}$/;
    return 1;
}

#=============================================================================
# SUBROUTINE: safe_name
# PURPOSE:    Validate an identifier token (model ID, infra name, whisper tag)
#             used as a subdirectory name or CLI token.
# ARGS:       $val   (scalar)        - Candidate token.
#             $label (scalar string) - Context label for error messages.
# RETURNS:    Validated $val string.
# THROWS:     Dies if $val is undef, a ref, starts with '-' or '.', or has '/'.
# SIDE FX:    None.
#=============================================================================
sub safe_name {
    my ( $val, $label ) = @_;
    die "ERROR: Unsafe $label: '" . sanitize_print($val) . "'\n"
      unless defined $val
      && !ref($val)
      && $val =~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/
      && $val !~ /^\.{1,2}$/;
    return $val;
}

#=============================================================================
# SUBROUTINE: safe_filename
# PURPOSE:    Validate a single leaf filename (e.g. sd_single filename) so it
#             cannot traverse directories, specify drives, or contain controls.
# ARGS:       $val   (scalar)        - Candidate leaf filename.
#             $label (scalar string) - Context label for error messages.
# RETURNS:    Validated leaf filename string.
# THROWS:     Dies if $val contains path separators, drive prefixes, or '..'.
# SIDE FX:    None.
#=============================================================================
sub safe_filename {
    my ( $val, $label ) = @_;
    die "ERROR: Unsafe $label: '" . sanitize_print($val) . "'\n"
      if !defined($val)
      || ref($val)
      || !length($val)
      || $val eq '.'
      || $val eq '..'
      || $val =~ m{[\\/\x00-\x1f\x7f]}
      || $val =~ /^[A-Za-z]:/;
    return $val;
}

=for security
Credential isolation, HTTPS transport, path containment, and lockfile integrity
work together to harden untrusted remote downloads. make_hf_curl_cfg() writes
HF_TOKEN into an O_EXCL mode-0600 curl -K file (never CLI argv, which leaks via
/proc/<pid>/cmdline) and restricts it strictly to https://huggingface.co.
rel_to_local() blocks drive letters, empty/dot segments, intermediate symlinks,
and Cwd::realpath() prefix escapes before any path enters the download queue.
acquire_models_lock() opens .setup_ai.lock with O_NOFOLLOW (where supported)
and non-blocking flock(LOCK_EX | LOCK_NB) so concurrent instances cannot race
on .part files or .verified_hashes.json.

=cut

#=============================================================================
# SUBROUTINE: is_https_url
# PURPOSE:    Confirm that a URL uses https:// and contains no whitespace or
#             control characters.
# ARGS:       $url (scalar string) - Candidate URL.
# RETURNS:    1 if valid HTTPS URL; 0 otherwise.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub is_https_url {
    my ($url) = @_;
    return defined($url) && $url =~ m{^https://[^\s\x00-\x1f\x7f]+$}i ? 1 : 0;
}

#=============================================================================
# SUBROUTINE: is_hf_url
# PURPOSE:    Check whether a URL belongs strictly to https://huggingface.co
#             before attaching HF_TOKEN credentials.
# ARGS:       $url (scalar string) - Candidate URL.
# RETURNS:    1 if origin is huggingface.co; 0 otherwise.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub is_hf_url {
    my ($url) = @_;

    # Require '/' or end-of-string so huggingface.co.attacker.tld is rejected
    return defined($url)
      && $url =~ m{^https://huggingface\.co(?:/|$)}i ? 1 : 0;
}

#=============================================================================
# SUBROUTINE: make_hf_curl_cfg
# PURPOSE:    Create a temporary mode-0600 curl -K config file carrying the
#             Authorization: Bearer header for huggingface.co requests.
# ARGS:       $url (scalar string) - Request URL being prepared.
# RETURNS:    List ($cfg_path, '-K', $cfg_path) when HF_TOKEN applies;
#             (undef, ()) otherwise.
# THROWS:     Dies if HF_TOKEN contains NUL/CR/LF or tempfile write fails.
# SIDE FX:    Creates an O_EXCL mode-0600 file in TMPDIR; caller must unlink.
#=============================================================================
sub make_hf_curl_cfg {
    my ($url) = @_;
    return ( undef, () )
      unless is_hf_url($url) && defined $ENV{HF_TOKEN} && length $ENV{HF_TOKEN};
    my $tok = $ENV{HF_TOKEN};

    # DEFENSIVE: Prevent CR/LF/quote breakout into extra curl -K directives
    die "ERROR: HF_TOKEN contains invalid control characters.\n"
      if $tok =~ /[\x00\r\n]/;
    $tok =~ s/([\\"])/\\$1/g;

    my ( $fh, $path ) =
      tempfile( '.hf_curl.XXXXXXXX', TMPDIR => 1, UNLINK => 0 );
    chmod 0600, $path unless $IS_WIN;
    binmode $fh;
    print $fh qq{header = "Authorization: Bearer $tok"\n} and close $fh
      or do {
        unlink $path;
        die "ERROR: Cannot write temporary curl auth config: $!\n";
      };
    return ( $path, '-K', $path );
}

#=============================================================================
# SUBROUTINE: file_size
# PURPOSE:    Return the exact byte size of a non-symlink regular file.
# ARGS:       $p (scalar string) - Filesystem path.
# RETURNS:    Integer byte size (>= 0) for regular files; undef if missing,
#             a directory, or a symbolic link.
# THROWS:     None.
# SIDE FX:    Performs lstat()/stat() on $p.
#=============================================================================
sub file_size {
    my ($p) = @_;

    # !-l rejects symlinks first; -s _ reuses the stat buffer from -f $p
    return ( defined($p) && !-l $p && -f $p ) ? ( -s _ // 0 ) : undef;
}

#=============================================================================
# SUBROUTINE: rel_to_local
# PURPOSE:    Convert an untrusted remote relative path into a local path
#             guaranteed to reside strictly inside $base without symlinks.
# ARGS:       $base (scalar string) - Local model root directory.
#             $rel  (scalar string) - Remote relative path from HF tree API.
# RETURNS:    Validated local filesystem path string.
# THROWS:     Dies on control chars, rooted/drive paths, '.'/'..', symlinks,
#             or Cwd::realpath() escape outside $base.
# SIDE FX:    Calls lstat() and Cwd::realpath() on existing path prefixes.
#=============================================================================
sub rel_to_local {
    my ( $base, $rel ) = @_;

    # Reject empty strings, control chars, drive prefixes, and rooted slashes
    die "ERROR: Unsafe relative path from remote API: '"
      . sanitize_print($rel) . "'\n"
      if !defined($rel)
      || !length($rel)
      || $rel =~ /[\x00-\x1f\x7f]/
      || $rel =~ /^[A-Za-z]:/
      || $rel =~ m{^[\\/]}
      || $rel =~ m{[\\/]$};

    my @segs = split m{[\\/]}, $rel, -1;    # -1 preserves trailing empty fields
    for my $s (@segs) {
        die "ERROR: Path traversal segment in remote path: '"
          . sanitize_print($rel) . "'\n"
          if !length($s) || $s eq '.' || $s eq '..';
    }

    # Probe every segment incrementally so symlinked subdirectories fail closed
    my $cur = $base;
    for my $s (@segs) {
        $cur = File::Spec->catfile( $cur, $s );
        die "ERROR: Refusing symlink component '$cur'\n" if -l $cur;
    }

 # Walk up to deepest existing ancestor and verify canonical prefix inside $base
    if ( -d $base ) {
        my $real_base = realpath($base);
        if ( defined $real_base ) {
            my $check = $cur;
            while ( !-e $check ) {
                my $parent = dirname($check);
                last if $parent eq $check;
                $check = $parent;
            }
            my $real_check = realpath($check);
            if ( defined $real_check ) {
                my $pfx = File::Spec->catdir( $real_base, '' );    # Trailing /
                die "ERROR: Resolved path escapes '$base'\n"
                  unless $real_check eq $real_base
                  || index( $real_check, $pfx ) == 0;
            }
        }
    }
    return $cur;
}

#=============================================================================
# SUBROUTINE: perl_sq
# PURPOSE:    Quote a scalar string as a safe Perl single-quoted literal for
#             code generation inside run_model.pl.
# ARGS:       $s (scalar string, optional) - Raw string value.
# RETURNS:    Single-quoted Perl literal with '\' and ''' escaped.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub perl_sq {
    my ($s) = @_;
    $s //= '';

    # Single-quoted Perl strings interpret only \\ and \' — no $ or @ expansion
    $s =~ s/([\\'])/\\$1/g;
    return "'$s'";
}

#=============================================================================
# SUBROUTINE: atomic_replace
# PURPOSE:    Atomically promote staged file $src over $dst across POSIX and
#             Windows without following symlinks or losing $dst on error.
# ARGS:       $src (scalar string) - Staged file on the same filesystem.
#             $dst (scalar string) - Destination file path.
# RETURNS:    1 on success; 0 if $dst is a symlink or replacement fails.
# THROWS:     None.
# SIDE FX:    Renames files on disk; loads Win32API::File on Windows if present.
#=============================================================================
sub atomic_replace {
    my ( $src, $dst ) = @_;
    return 0 if -l $dst;
    return 1 if rename( $src, $dst );

    # DEFENSIVE: Win32 rename() fails when $dst exists. Prefer MoveFileEx with
    # MOVEFILE_REPLACE_EXISTING; otherwise rename $dst to a unique .bak first
    # and restore it if promoting $src fails (never unlink $dst destructively).
    if ( $IS_WIN && -e $dst ) {
        local $@;
        my $win_ok = eval {
            require Win32API::File;
            Win32API::File::MoveFileEx( $src, $dst,
                Win32API::File::MOVEFILE_REPLACE_EXISTING() );
        };
        return 1 if $win_ok;
        my $bak = "$dst.bak.$$." . int( time() * 1_000_000 );
        if ( rename( $dst, $bak ) ) {
            if ( rename( $src, $dst ) ) {
                unlink $bak;
                return 1;
            }
            rename( $bak, $dst );
        }
    }
    return 0;
}

#=============================================================================
# SUBROUTINE: retry_delay
# PURPOSE:    Compute exponential backoff delay in seconds (5 * 2^(n-1)),
#             capped at 60 seconds.
# ARGS:       $attempt (integer >= 1) - 1-based failed attempt number.
# RETURNS:    Delay in seconds (5, 10, 20, 40, 60, ...).
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub retry_delay {
    my $d = 5 * ( 2**( $_[0] - 1 ) );
    return $d > 60 ? 60 : $d;
}

#=============================================================================
# SUBROUTINE: interruptible_sleep
# PURPOSE:    Sleep up to $seconds in short 0.1s slices while polling
#             $should_stop so deferred %SIG handlers (especially on MSWin32)
#             break out of retry waits immediately.
# ARGS:       $seconds     (number)            - Total wait duration in secs.
#             $should_stop (coderef, optional) - Returns true on stop signal.
# RETURNS:    1 if interrupted early by $should_stop->(); 0 otherwise.
# THROWS:     None.
# SIDE FX:    Calls Time::HiRes::sleep() in <= 0.1s increments.
#=============================================================================
sub interruptible_sleep {
    my ( $seconds, $should_stop ) = @_;
    return 1 if $should_stop && $should_stop->();
    return 0 if !defined($seconds) || $seconds <= 0;

    # DEFENSIVE: On MSWin32, win32_ctrlhandler sets PL_psig_pend on a separate
    # console thread without waking Win32 Sleep()/MsgWaitForMultipleObjects().
    # Slicing into 0.1s steps runs PERL_ASYNC_CHECK() 10x/sec during backoffs.
    my $deadline = time() + $seconds;
    while (1) {
        return 1 if $should_stop && $should_stop->();
        my $rem = $deadline - time();
        last if $rem <= 0;
        sleep( $rem > 0.1 ? 0.1 : $rem );
    }
    return ( $should_stop && $should_stop->() ) ? 1 : 0;
}

#=============================================================================
# SUBROUTINE: uri_escape_path
# PURPOSE:    Percent-encode characters outside unreserved URI path tokens
#             while preserving '/' path separators.
# ARGS:       $p (scalar string) - Relative repository file or revision path.
# RETURNS:    URI path-encoded string.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub uri_escape_path {
    my ($p) = @_;
    $p =~ s{([^A-Za-z0-9._~/-])}{sprintf('%%%02X', ord($1))}ge;
    return $p;
}

#=============================================================================
# SUBROUTINE: write_stamp
# PURPOSE:    Record a localtime completion marker (.build_ok / .venv_ok) for
#             --resume detection without writing through symlinks.
# ARGS:       $path (scalar string) - Stamp file path.
# RETURNS:    Void (warns non-fatally if open/write/close fails).
# THROWS:     None.
# SIDE FX:    Writes timestamp file to disk.
#=============================================================================
sub write_stamp {
    my ($path) = @_;
    return if -l $path;
    open my $fh, '>', $path or do {
        warn "WARN: Cannot write stamp '$path': $!\n";
        return;
    };
    my $ok = print $fh scalar(localtime) . "\n";
    close $fh or $ok = 0;
    warn "WARN: Failed writing stamp '$path': $!\n" unless $ok;
}

#=============================================================================
# SUBROUTINE: acquire_models_lock
# PURPOSE:    Acquire an exclusive non-blocking advisory lock on
#             <--models-dir>/.setup_ai.lock to block concurrent writers.
# ARGS:       $dir (scalar string) - Models storage directory path.
# RETURNS:    Open locked filehandle (caller keeps alive for process lifetime).
# THROWS:     Dies if lockfile is a symlink, cannot open, or is already held.
# SIDE FX:    Creates/truncates .setup_ai.lock (mode 0600) and writes "$$".
#=============================================================================
sub acquire_models_lock {
    my ($dir) = @_;
    my $lock_path = File::Spec->catfile( $dir, '.setup_ai.lock' );
    die "ERROR: Refusing symlink lockfile '$lock_path'\n" if -l $lock_path;

    # DEFENSIVE: Combine -l precheck with kernel O_NOFOLLOW (when exported by
    # Fcntl) to close the TOCTOU symlink-swap window on sysopen().
    my $flags    = O_CREAT | O_RDWR;
    my $nofollow = eval { Fcntl::O_NOFOLLOW() };
    $flags |= $nofollow if defined $nofollow;
    sysopen( my $fh, $lock_path, $flags, 0600 )
      or die "ERROR: Cannot open lockfile '$lock_path': $!\n";
    local $@;
    my $locked;
    my $ok = eval { $locked = flock( $fh, LOCK_EX | LOCK_NB ); 1 };

    if ( !$ok ) {
        my $err = $@ || $!;
        close $fh;
        die "ERROR: Failed locking '$lock_path': $err\n";
    }
    if ( !$locked ) {
        my $err = $!;
        if ( $!{EWOULDBLOCK} || $!{EAGAIN} || $IS_WIN ) {

            # On Windows, mandatory byte-range locking blocks reads on locked
            # handles; read holder PID only on POSIX advisory locks.
            my $holder = '';
            if ( !$IS_WIN && seek( $fh, 0, 0 ) ) {
                $holder = <$fh> // '';
                chomp $holder;
            }
            close $fh;
            $holder ||= 'unknown';
            die
"ERROR: Another setup_ai.pl instance (PID $holder) is already writing to '$dir'.\n"
              . "Stop it first before starting a new run.\n";
        }
        close $fh;
        die "ERROR: flock failed on '$lock_path': $err\n";
    }
    truncate( $fh, 0 );
    seek( $fh, 0, 0 );
    print $fh "$$\n";
    select( ( select($fh), $| = 1 )[0] );    # Hot-flush PID without IO::Handle
    return $fh;
}

#=============================================================================
# SUBROUTINE: term_cols
# PURPOSE:    Query active terminal column width for progress bar layout
#             without risking line-wrap corruption on narrow terminals.
# ARGS:       None.
# RETURNS:    Integer column width (>= 50; defaults to 100 if unknown/< 50).
# THROWS:     None.
# SIDE FX:    Reads $ENV{COLUMNS} or invokes 'tput cols' on POSIX.
#=============================================================================
sub term_cols {
    my $c = $ENV{COLUMNS} || 0;
    if ( !$c && !$IS_WIN ) {
        my $t = capture_cmd( 1, 'tput', 'cols' );
        $c = $1 if defined $t && $t =~ /(\d+)/;
    }
    return ( !$c || $c < 50 ) ? 100 : $c;
}

#=============================================================================
# SUBROUTINE: fit_line
# PURPOSE:    Clamp a single dashboard line strictly below $max_cols so soft
#             terminal wrapping never desynchronizes ANSI cursor-up counts.
# ARGS:       $line     (scalar string) - Formatted dashboard row.
#             $max_cols (integer)       - Terminal width in columns.
# RETURNS:    String of length <= $max_cols - 1 (with trailing '~' if clipped).
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub fit_line {
    my ( $line, $max_cols ) = @_;
    my $limit = $max_cols - 1;    # Leave 1 col margin to prevent auto-wrap
    return length($line) <= $limit
      ? $line
      : substr( $line, 0, $limit - 1 ) . '~';
}

#=============================================================================
# SUBROUTINE: short_name
# PURPOSE:    Middle-truncate long filenames ('head...tail') so quantization
#             suffixes (.gguf) and prefixes remain visible in worker rows.
# ARGS:       $name (scalar string) - Original filename.
#             $max  (integer)       - Maximum display width.
# RETURNS:    Abbreviated filename string of length <= $max.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub short_name {
    my ( $name, $max ) = @_;
    return $name                    if length($name) <= $max;
    return substr( $name, 0, $max ) if $max < 7;
    my $head = int( ( $max - 3 ) / 2 );
    return
        substr( $name, 0, $head ) . '...'
      . substr( $name, -( $max - 3 - $head ) );
}

#=============================================================================
# SUBROUTINE: fmt_size
# PURPOSE:    Format a byte count using binary IEC-magnitude units (B..TB).
# ARGS:       $bytes (number) - Raw byte count.
# RETURNS:    Human-readable size string (e.g. '8.42 GB', '0 B').
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub fmt_size {
    my ($bytes) = @_;
    return '0 B' if !$bytes || $bytes <= 0;
    for my $u (
        [ 1024**4, '%.2f TB' ],
        [ 1024**3, '%.2f GB' ],
        [ 1024**2, '%.1f MB' ],
        [ 1024,    '%.1f KB' ],
      )
    {
        return sprintf( $u->[1], $bytes / $u->[0] ) if $bytes >= $u->[0];
    }
    return sprintf( '%d B', $bytes );
}

#=============================================================================
# SUBROUTINE: fmt_rate
# PURPOSE:    Format a transfer rate in bytes/sec as fixed-width KB/s or MB/s.
# ARGS:       $bps (number) - Throughput in bytes per second.
# RETURNS:    Fixed-width throughput string (or '  -- MB/s' when idle).
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub fmt_rate {
    my ($bps) = @_;
    return '  -- MB/s' if !$bps || $bps <= 0;
    return $bps >= 1024**2
      ? sprintf( '%5.1f MB/s', $bps / ( 1024**2 ) )
      : sprintf( '%5.1f KB/s', $bps / 1024 );
}

#=============================================================================
# SUBROUTINE: fmt_eta
# PURPOSE:    Format an estimated remaining duration in seconds into a compact
#             human-readable string ('4m12s', '2h05m', '1d03h', '2w1d').
# ARGS:       $sec (number) - Estimated seconds remaining.
# RETURNS:    Compact ETA string, or '--:--' for invalid/NaN/infinite inputs.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub fmt_eta {
    my ($sec) = @_;

    # $sec != $sec detects IEEE NaN; 9**9**9 constructs positive Infinity
    return '--:--'
      if !defined($sec) || $sec < 0 || $sec != $sec || $sec == 9**9**9;
    $sec = int( $sec + 0.5 );
    return sprintf( '%dm%02ds', int( $sec / 60 ), $sec % 60 ) if $sec < 3600;
    return
      sprintf( '%dh%02dm', int( $sec / 3600 ), int( ( $sec % 3600 ) / 60 ) )
      if $sec < 86400;
    return
      sprintf( '%dd%02dh', int( $sec / 86400 ), int( ( $sec % 86400 ) / 3600 ) )
      if $sec < 604800;
    my $w = int( $sec / 604800 );
    return $w > 999
      ? '>999w'
      : sprintf( '%dw%dd', $w, int( ( $sec % 604800 ) / 86400 ) );
}

#=============================================================================
# SUBROUTINE: fmt_bar
# PURPOSE:    Render an ASCII progress bar ('[====>.....]') of width $width.
# ARGS:       $pct   (number)  - Completion percentage (clamped to 0..100).
#             $width (integer) - Interior character width of the bar.
# RETURNS:    Bracketed ASCII progress bar string.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub fmt_bar {
    my ( $pct, $width ) = @_;
    $pct = !defined($pct) || $pct < 0 ? 0 : $pct > 100 ? 100 : $pct;
    my $filled = int( ( $pct / 100 ) * $width );
    return '[' . ( '=' x $width ) . ']' if $filled >= $width;
    return '[' . ( '.' x $width ) . ']' if $filled <= 0;
    return
        '['
      . ( '=' x ( $filled - 1 ) ) . '>'
      . ( '.' x ( $width - $filled ) ) . ']';
}

#=============================================================================
# SUBROUTINE: run_cmd
# PURPOSE:    Execute a foreground build/setup command without a shell and
#             die if its exit status is non-zero.
# ARGS:       @cmd - Executable name/path followed by literal arguments.
# RETURNS:    Void on exit status 0.
# THROWS:     Dies if @cmd is empty or the child process exits non-zero.
# SIDE FX:    Streams child STDOUT/STDERR directly to the parent console.
#=============================================================================
sub run_cmd {
    my (@cmd) = @_;
    die "ERROR: Empty command\n" unless @cmd;
    my $exe = has_tool( $cmd[0] ) // $cmd[0];
    print "==> Running: @cmd\n";
    my $rc = system( {$exe} $exe, @cmd[ 1 .. $#cmd ] );    # Bypass /bin/sh
    return if $rc == 0;

    # DEFENSIVE: POSIX system() masks SIGINT in parent; honor child SIGINT/TERM
    # immediately instead of letting Stage 1/2 eval treat Ctrl-C as non-fatal.
    my $sig = !$IS_WIN ? ( $rc & 127 ) : 0;
    exit( 128 + $sig ) if $sig == 2 || $sig == 15;
    die "ERROR: Command failed (exit " . ( $rc >> 8 ) . "): @cmd\n";
}

#=============================================================================
# SUBROUTINE: run_cmd_retry
# PURPOSE:    Execute a network-sensitive foreground command (git, pip) with
#             up to $retries attempts and exponential backoff.
# ARGS:       $label (scalar string) - Step label for progress/retry logs.
#             @cmd                   - Executable and literal argument list.
# RETURNS:    1 as soon as an attempt exits 0.
# THROWS:     Dies if @cmd is empty or all $retries attempts exit non-zero;
#             exits 130/143 if child was killed by SIGINT/SIGTERM on POSIX.
# SIDE FX:    Spawns child processes and sleeps between failed attempts.
#=============================================================================
sub run_cmd_retry {
    my ( $label, @cmd ) = @_;
    die "ERROR: Empty command\n" unless @cmd;
    my $exe = has_tool( $cmd[0] ) // $cmd[0];
    for my $attempt ( 1 .. $retries ) {
        print "==> [$label attempt $attempt/$retries] @cmd\n";
        my $rc = system( {$exe} $exe, @cmd[ 1 .. $#cmd ] );
        return 1 if $rc == 0;
        my $sig = !$IS_WIN ? ( $rc & 127 ) : 0;
        exit( 128 + $sig ) if $sig == 2 || $sig == 15;
        my $code = $rc >> 8;
        die "$label failed after $retries attempts (last exit $code)\n"
          if $attempt >= $retries;
        my $delay = retry_delay($attempt);
        warn "!!  $label failed (exit $code); retrying in ${delay}s...\n";
        sleep $delay;
    }
}

#=============================================================================
# SUBROUTINE: find_sub_exe
# PURPOSE:    Probe candidate subdirectory layouts and OS executable suffixes
#             under $root to locate a built or installed binary.
# ARGS:       $root (scalar string)        - Root build or venv directory.
#             $subs (arrayref of arrayrefs)- Candidate relative subdir paths.
#             $name (scalar string)        - Base binary name (without .exe).
# RETURNS:    First existing executable path, or default primary path if
#             not yet built.
# THROWS:     None.
# SIDE FX:    Probes filesystem via is_exe().
#=============================================================================
sub find_sub_exe {
    my ( $root, $subs, $name ) = @_;
    my @nms =
        ( length($EXE) && $name !~ /\Q$EXE\E$/i )
      ? ( "$name$EXE", $name )
      : ($name);
    for my $sub (@$subs) {
        for my $nm (@nms) {
            my $p = File::Spec->catfile( $root, @$sub, $nm );
            return $p if is_exe($p);
        }
    }
    return File::Spec->catfile( $root, @{ $subs->[0] }, $nms[0] );
}

#=============================================================================
# SUBROUTINE: resolve_engine_bin
# PURPOSE:    Resolve a CMake target binary across single-config (Ninja/Make
#             'build/bin/<target>') and multi-config (MSVC/Xcode 'Release')
#             output layouts.
# ARGS:       $build_dir (scalar string) - CMake build directory.
#             $target    (scalar string) - Target binary name.
# RETURNS:    Resolved (or expected default) binary path string.
# THROWS:     None.
# SIDE FX:    Probes filesystem via find_sub_exe().
#=============================================================================
sub resolve_engine_bin {
    return find_sub_exe( $_[0],
        [ ['bin'], [ 'bin', 'Release' ], ['Release'], [] ], $_[1] );
}

#=============================================================================
# SUBROUTINE: is_infra_built
# PURPOSE:    Check whether a C/C++ infrastructure repository has already
#             completed a successful build (for --resume and launcher checks).
# ARGS:       $inf   (hashref)       - Infra entry from ai_config.yaml.
#             $build (scalar string) - Path to '<base_dir>/<name>/build'.
# RETURNS:    1 if .build_ok exists, all declared targets exist, or a built
#             executable is present when targets is empty; 0 otherwise.
# THROWS:     None.
# SIDE FX:    Reads filesystem metadata and build output directories.
#=============================================================================
sub is_infra_built {
    my ( $inf, $build ) = @_;
    return 1 if -f File::Spec->catfile( $build, '.build_ok' );
    my @targets = @{ $inf->{targets} || [] };
    if (@targets) {
        return !( grep { !is_exe( resolve_engine_bin( $build, $_ ) ) }
            @targets ) ? 1 : 0;
    }
    for my $sub ( ['bin'], [ 'bin', 'Release' ], ['Release'] ) {
        my $dir = File::Spec->catdir( $build, @$sub );
        next unless -d $dir && opendir( my $dh, $dir );
        my $found =
          grep { !/^\./ && is_exe( File::Spec->catfile( $dir, $_ ) ) }
          readdir($dh);
        closedir $dh;
        return 1 if $found;
    }
    return 0;
}

#=============================================================================
# SUBROUTINE: venv_exe
# PURPOSE:    Resolve an executable inside <--dir>/venv across POSIX ('bin/')
#             and Windows ('Scripts\').
# ARGS:       $name (scalar string) - Executable base name (e.g. 'python').
# RETURNS:    Path to executable inside $venv_dir.
# THROWS:     None.
# SIDE FX:    Probes $venv_dir via find_sub_exe().
#=============================================================================
sub venv_exe {
    return find_sub_exe( $venv_dir,
        [ $IS_WIN ? ( ['Scripts'], ['bin'] ) : ( ['bin'], ['Scripts'] ) ],
        $_[0] );
}

#=============================================================================
# SUBROUTINE: find_system_python
# PURPOSE:    Locate a working Python 3 interpreter in PATH while rejecting
#             legacy Python 2 or Windows Store stub shims.
# ARGS:       None.
# RETURNS:    Command name ('python3' or 'python') on success; undef if none.
# THROWS:     None.
# SIDE FX:    Invokes candidate interpreter with 'sys.version_info[0]'.
#=============================================================================
sub find_system_python {
    for my $cand ( $IS_WIN ? qw(python python3) : qw(python3 python) ) {
        next unless has_tool($cand);
        my $out =
          capture_cmd( 1, $cand, '-c',
            'import sys; print(sys.version_info[0])' );
        return $cand if defined $out && $out =~ /^3\b/;
    }
    return undef;
}

#=============================================================================
# SUBROUTINE: is_venv_ready
# PURPOSE:    Check whether <--dir>/venv is already provisioned (for --resume
#             and weights-only runtime detection).
# ARGS:       None.
# RETURNS:    1 if venv python exists along with .venv_ok or HF CLI; 0 else.
# THROWS:     None.
# SIDE FX:    Probes $venv_dir files.
#=============================================================================
sub is_venv_ready {
    return 0 unless is_exe( venv_exe('python') );
    return 1 if -f File::Spec->catfile( $venv_dir, '.venv_ok' );
    return ( grep { is_exe( venv_exe($_) ) } qw(hf huggingface-cli) ) ? 1 : 0;
}

#=============================================================================
# SUBROUTINE: check_prereqs
# PURPOSE:    Verify hard prerequisite 'curl' (when downloading weights) and
#             probe optional Stage 1 (git/cmake/nvcc) and Stage 2 (Python 3)
#             toolchains non-fatally unless --fail-fast is active.
# ARGS:       $failed_env_ref (hashref) - Mutated with stage failure reasons.
# RETURNS:    Two-element list: ($can_build, $can_python) boolean flags.
# THROWS:     Dies if 'curl' is missing (without --skip-models), or if an
#             unskipped Stage 1/2 tool is missing under --fail-fast.
# SIDE FX:    Warns to STDERR and records missing tools in %$failed_env_ref.
#=============================================================================
sub check_prereqs {
    my ($failed_env_ref) = @_;
    if ( !$skip_models ) {
        has_tool('curl')
          or die "ERROR: Required tool 'curl' not found in PATH.\n";
    }

    my ( $can_build, $can_python ) = ( 1, 1 );

    # Probe Stage 1 build tools only when at least one engine needs building
    if (
        !$skip_build
        && grep {
            !$resume
              || !is_infra_built( $_,
                File::Spec->catdir( $base_dir, $_->{name}, 'build' ) )
        } @INFRA
      )
    {
        my @build_tools = qw(git cmake);

        # Require nvcc only if any infra entry enables a CUDA CMake flag
        push @build_tools, 'nvcc'
          if grep { /CUDA/i } map { @{ $_->{cmake} || [] } } @INFRA;
        my %seen;
        my @missing =
          grep { !$seen{$_}++ && !has_tool($_) } @build_tools;
        if (@missing) {
            my $msg = 'missing tool(s): ' . join( ', ', @missing );
            die "ERROR: Required build tool(s) not found in PATH ($msg).\n"
              if $fail_fast;
            warn
"!!  [WARN] Skipping C/C++ engine builds ($msg); continuing to download weights.\n";
            $failed_env_ref->{'build-prereqs'} = $msg;
            $can_build = 0;
        }
    }

    # Probe Stage 2 Python 3 only when venv provisioning is actually needed
    if ( !$skip_python && %$py_cfg && ( !$resume || !is_venv_ready() ) ) {
        if ( !find_system_python() ) {
            my $msg = 'Python 3 interpreter not found in PATH';
            die "ERROR: Required $msg.\n" if $fail_fast;
            warn
"!!  [WARN] Skipping Python venv provisioning ($msg); continuing to download weights.\n";
            $failed_env_ref->{'python-venv'} = $msg;
            $can_python = 0;
        }
    }

    return ( $can_build, $can_python );
}

#=============================================================================
# SUBROUTINE: hf_list_files_recursive
# PURPOSE:    Fetch and memoize the recursive file listing (path, byte size,
#             and LFS SHA256 oid) for a Hugging Face repository and revision.
# ARGS:       $repo (scalar string)           - Validated 'org/name' slug.
#             $rev  (scalar string, optional) - Branch/tag/SHA (default 'main').
# RETURNS:    List of hashrefs: { path => ..., size => ..., sha256 => ... }.
# THROWS:     Dies on invalid repo/rev or if all $retries API attempts fail.
# SIDE FX:    Populates %HF_TREE_CACHE; performs HTTPS requests via curl.
#=============================================================================
sub hf_list_files_recursive {
    my ( $repo, $rev ) = @_;
    die "ERROR: Invalid Hugging Face repo '" . sanitize_print($repo) . "'\n"
      unless safe_repo($repo);
    $rev //= 'main';
    die "ERROR: Invalid Hugging Face rev '" . sanitize_print($rev) . "'\n"
      unless $rev =~ /^[A-Za-z0-9._\/-]+$/ && $rev !~ /\.\./;

    # NUL separator prevents collisions between repo and rev in cache keys
    my $ckey = "$repo\0$rev";
    return @{ $HF_TREE_CACHE{$ckey} } if exists $HF_TREE_CACHE{$ckey};

    my $url =
        "https://huggingface.co/api/models/$repo/tree/"
      . uri_escape_path($rev)
      . '?recursive=true';
    my $last_err = '';

    for my $attempt ( 1 .. $retries ) {
        my ( $cfg_path, @auth ) = make_hf_curl_cfg($url);
        my $json = capture_cmd(
            0,        'curl',          '-fsSLg', '--proto',
            '=https', '--proto-redir', '=https', '--connect-timeout',
            '30',     '--max-time',    $timeout, @auth,
            '--',     $url
        );
        unlink $cfg_path if defined $cfg_path;
        if ( defined $json && length $json ) {
            local $@;
            my $parsed;
            my $ok = eval { $parsed = decode_json($json); 1 };
            if ( $ok && ref($parsed) eq 'ARRAY' ) {
                my @files = map {
                    my $lfs = ref( $_->{lfs} ) eq 'HASH' ? $_->{lfs} : {};
                    {
                        path   => $_->{path}   // '',
                        size   => $lfs->{size} // $_->{size} // 0,
                        sha256 => lc( $lfs->{oid} // '' ),
                    }
                } grep { ref($_) eq 'HASH' && ( $_->{type} // '' ) eq 'file' }
                  @$parsed;
                $HF_TREE_CACHE{$ckey} = \@files;
                return @files;
            }
            $last_err = ( !$ok ? $@ : '' ) || 'unexpected JSON response';
        }
        else {
            $last_err = "curl exit " . ( $? >> 8 );
        }

        if ( $attempt < $retries ) {
            my $delay = retry_delay($attempt);
            warn
"!!  HF API query failed for $repo ($last_err); retrying ($attempt/$retries) in ${delay}s...\n";
            sleep $delay;
        }
    }

    die "HF API query failed for $repo after $retries attempts ($last_err)\n";
}

#=============================================================================
# SUBROUTINE: remote_url_size
# PURPOSE:    Determine the final payload byte length of an HTTPS URL via
#             redirect-following HTTP HEAD requests.
# ARGS:       $url         (scalar string)     - Target HTTPS URL.
#             $should_stop (coderef, optional) - Stop-signal predicate.
# RETURNS:    Numeric Content-Length in bytes, or undef if unavailable/stopped.
# THROWS:     Dies if $url is not a valid HTTPS URL.
# SIDE FX:    Issues up to 3 curl -I HEAD requests.
#=============================================================================
sub remote_url_size {
    my ( $url, $should_stop ) = @_;
    die "ERROR: Refusing non-HTTPS URL: '" . sanitize_print($url) . "'\n"
      unless is_https_url($url);
    for my $attempt ( 1 .. 3 ) {
        return undef if $should_stop && $should_stop->();
        my ( $cfg_path, @auth ) = make_hf_curl_cfg($url);
        my $hdr = capture_cmd(
            0,        'curl',          '-fsSILg', '--proto',
            '=https', '--proto-redir', '=https',  '--connect-timeout',
            '20',     '--max-time',    '60',      @auth,
            '--',     $url
        );
        unlink $cfg_path if defined $cfg_path;
        return undef     if $should_stop && $should_stop->();
        if ( defined $hdr ) {

           # DEFENSIVE: Walk all headers so a 302 redirect's 'Content-Length: 0'
           # is overwritten by the final CDN 200 response's Content-Length.
            my $size;
            $size = $1 while $hdr =~ /^content-length:\s*(\d+)/igm;
            return $size + 0 if defined $size;    # + 0 coerces string to IV/NV
        }
        last
          if $attempt < 3
          && interruptible_sleep( 2 * $attempt, $should_stop );
    }
    return undef;
}

#=============================================================================
# SUBROUTINE: hf_resolve_url_meta
# PURPOSE:    Resolve expected byte size and LFS SHA256 checksum for a direct
#             file URL (extracting HF tree metadata when hosted on HF Hub).
# ARGS:       $url          (scalar string)           - Direct HTTPS file URL.
#             $explicit_sha (scalar string, optional) - Pinned 64-hex SHA256.
# RETURNS:    Two-element list: ($size_bytes_or_undef, $lowercase_sha256_or_empty).
# THROWS:     Dies if $url is not a valid HTTPS URL.
# SIDE FX:    Queries HF tree API (cached) or falls back to remote_url_size().
#=============================================================================
sub hf_resolve_url_meta {
    my ( $url, $explicit_sha ) = @_;
    die "ERROR: Refusing non-HTTPS URL: '" . sanitize_print($url) . "'\n"
      unless is_https_url($url);
    my $sha =
      ( defined $explicit_sha && $explicit_sha =~ /^[0-9a-fA-F]{64}$/ )
      ? lc($explicit_sha)
      : '';

 # Parse Hugging Face /resolve/<rev>/<path> URLs to obtain authoritative lfs.oid
    if ( $url =~
        m{^https://huggingface\.co/([^/]+/[^/]+)/resolve/([^/]+)/([^?#]+)}i )
    {
        my ( $repo, $rev, $raw_path ) = ( $1, $2, $3 );
        my $dec_path = $raw_path;
        $dec_path =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        if ( safe_repo($repo) ) {
            local $@;
            my @tree;
            my $ok = eval { @tree = hf_list_files_recursive( $repo, $rev ); 1 };
            if ($ok) {
                my ($hit) =
                  grep { $_->{path} eq $dec_path || $_->{path} eq $raw_path }
                  @tree;
                if ($hit) {
                    return ( $hit->{size}, $sha || $hit->{sha256} || '' );
                }
            }
        }
    }
    return ( remote_url_size($url), $sha );
}

#=============================================================================
# SUBROUTINE: file_sha256
# PURPOSE:    Stream a regular non-symlink file through Digest::SHA in 1 MiB
#             raw chunks and return its lowercase 64-character hex SHA256.
# ARGS:       $path        (scalar string)     - Local file path to hash.
#             $should_stop (coderef, optional) - Stop-signal predicate.
# RETURNS:    Lowercase 64-hex SHA256 string, or '' on missing/symlink/stop/IO.
# THROWS:     None (traps I/O exceptions via eval and warns unless stopped).
# SIDE FX:    Reads file sequentially in 1 MiB blocks from disk.
#=============================================================================
sub file_sha256 {
    my ( $path, $should_stop ) = @_;
    return '' unless defined($path) && !-l $path && -f $path;
    return '' if $should_stop && $should_stop->();
    local $@;

    # DEFENSIVE: Read in 1 MiB Perl sysread() chunks instead of monolithic XS
    # $sha->addfile() so PERL_ASYNC_CHECK() dispatches Ctrl-C signals promptly
    # on MSWin32 rather than blocking until a multi-ten-GB file finishes EOF.
    my ( $hex, $stopped ) = ( '', 0 );
    my $ok = eval {
        open my $fh, '<:raw', $path or die "$!\n";
        my $sha = Digest::SHA->new(256);
        my $buf = '';
        while (1) {
            if ( $should_stop && $should_stop->() ) {
                $stopped = 1;
                last;
            }
            my $n = sysread( $fh, $buf, 1_048_576 );
            if ( !defined $n ) {
                next if $!{EINTR};
                my $err = $!;
                close $fh;
                die "$err\n";
            }
            last if $n == 0;
            $sha->add($buf);
        }
        close $fh;
        $hex = lc( $sha->hexdigest ) unless $stopped;
        1;
    };
    return '' if $stopped;
    warn "WARN: SHA256 read failed for '$path': $@\n" unless $ok;
    return $hex;
}

#=============================================================================
# SUBROUTINE: run_curl
# PURPOSE:    Download a single HTTPS URL to $dest via curl (without curl's
#             internal --retry so Perl owns backoff) while polling WNOHANG for
#             immediate Ctrl-C termination on Windows/serial runs and orphan
#             reaping inside POSIX parallel workers.
# ARGS:       $url         (scalar string)     - Validated HTTPS URL.
#             $dest        (scalar string)     - Target '.part' file path.
#             $resume_dl   (boolean)           - Pass '-C -' if $dest has bytes.
#             $quiet       (boolean)           - Suppress curl stderr/progress.
#             $parent_pid  (integer, optional) - Worker's original parent PID.
#             $should_stop (coderef, optional) - Serial stop-signal predicate.
# RETURNS:    Raw wait status ($?) from curl (0 on HTTP 2xx/206 success;
#             130 << 8 when aborted via $should_stop).
# THROWS:     Calls POSIX::_exit(143) inside worker if $parent_pid changes.
# SIDE FX:    Writes/appends $dest, spawns/reaps curl, unlinks auth tempfile.
#=============================================================================
sub run_curl {
    my ( $url, $dest, $resume_dl, $quiet, $parent_pid, $should_stop ) = @_;
    return 1 unless is_https_url($url);

    # Reject '-' so curl never streams binary weights to STDOUT instead of disk
    return 1 if !defined($dest) || !length($dest) || $dest eq '-' || -l $dest;
    return 130 << 8 if $should_stop && $should_stop->();
    my $curl_exe = has_tool('curl') or return 127 << 8;

    my @mode =
        $quiet                                   ? ('-fsLg')
      : ( !$CAN_FORK && $progress && -t STDOUT ) ? ( '-fLg', '--progress-bar' )
      :                                            ('-fsSLg');
    my ( $cfg_path, @auth ) = make_hf_curl_cfg($url);
    my @cmd = (
        $curl_exe,       @mode,    '--proto',           '=https',
        '--proto-redir', '=https', '--connect-timeout', '30',
        '--speed-time',  $timeout, '--speed-limit',     '1024',
    );
    my $cur_sz = file_size($dest);
    push @cmd, ( '-C', '-' ) if $resume_dl && defined($cur_sz) && $cur_sz > 0;
    push @cmd, ( @auth, '-o', $dest, '--', $url );

    my $cpid;
    if ($CAN_FORK) {

        # DEFENSIVE: Fork curl on both POSIX workers and POSIX serial mode so
        # system() never masks SIGINT in the parent and workers can watch ppid.
        $cpid = fork();
        if ( !defined $cpid ) {
            unlink $cfg_path if defined $cfg_path;
            return -1;
        }
        if ( $cpid == 0 ) {
            exec( { $cmd[0] } @cmd ) or _exit(127);
        }
    }
    elsif ($IS_WIN) {

        # DEFENSIVE: Spawn curl.exe asynchronously via Win32 P_NOWAIT (mode 1)
        # and poll WNOHANG below. Synchronous system() blocks inside C
        # win32_msgwait(INFINITE) without dispatching Perl %SIG handlers and
        # emits a spurious 'Can't spawn' warning on STATUS_CONTROL_C_EXIT.
        $cpid = system( 1, @cmd );
        if ( !defined($cpid) || $cpid <= 0 ) {
            unlink $cfg_path if defined $cfg_path;
            return -1;
        }
    }
    else {
        my $rc = system( { $cmd[0] } @cmd );
        unlink $cfg_path if defined $cfg_path;
        return $rc;
    }

    while (1) {
        my $res = waitpid( $cpid, WNOHANG );
        if ( $res == $cpid ) {
            my $rc = $?;
            unlink $cfg_path if defined $cfg_path;
            return $rc;
        }
        if ( $res < 0 ) {
            unlink $cfg_path if defined $cfg_path;
            return -1;
        }
        if ( $parent_pid && $CAN_FORK && getppid() != $parent_pid ) {
            kill 'TERM', $cpid;
            sleep 0.25;
            kill 'KILL', $cpid if waitpid( $cpid, WNOHANG ) == 0;
            unlink $cfg_path if defined $cfg_path;
            _exit(143);
        }
        if ( $should_stop && $should_stop->() ) {
            kill 'TERM', $cpid;    # Sends CTRL_BREAK_EVENT to pgrp on MSWin32
            my $reaped = 0;
            for ( 1 .. 5 ) {
                if ( waitpid( $cpid, WNOHANG ) != 0 ) {
                    $reaped = 1;
                    last;
                }
                sleep 0.05;
            }
            if ( !$reaped ) {
                kill 'KILL', $cpid;    # TerminateProcess() on MSWin32
                waitpid( $cpid, 0 );
            }
            unlink $cfg_path if defined $cfg_path;
            return 130 << 8;
        }
        sleep 0.1;
    }
}

=for architecture
Every weight file transitions through a two-round atomic staging pipeline:
(1) an existing final file fast-skips in O(1) when its (size, mtime, ctime,
ino) stat signature and expected lfs.oid match .verified_hashes.json (unlike
--verify-only, which intentionally bypasses the cache to detect silent disk
bit-rot); (2) Round 1 downloads into <dest>.part with HTTP Range resume
('-C -'), automatically resetting byte-range state on HTTP 416/curl exits 33
or 22; (3) if post-download byte size or SHA256 mismatches (e.g. corrupted
pre-existing .part), Round 2 deletes .part and performs a clean byte-0
re-download before atomically renaming <dest>.part -> <dest> and recording the
fresh stat+SHA256 tuple.

=cut

#=============================================================================
# SUBROUTINE: download_and_verify
# PURPOSE:    Execute fast-skip ledger check, 2-round resumable .part staging,
#             exact size + SHA256 verification, and atomic promotion for one
#             download queue item.
# ARGS:       $item         (hashref)           - { url, dest, sha256, size }.
#             $emit         (coderef, optional) - Worker NDJSON emitter.
#             $parent_pid   (integer, optional) - Supervisor PID for watch.
#             $verified_ref (hashref, optional) - Loaded .verified_hashes.json.
#             $should_stop  (coderef, optional) - Serial stop-signal predicate.
# RETURNS:    0 on verified success/skip; non-zero exit code (1..255) on fail
#             (130/143 when interrupted cleanly via $should_stop).
# THROWS:     Calls POSIX::_exit(143) in forked worker if supervisor vanishes.
# SIDE FX:    Creates/deletes <dest>.part, atomically writes <dest>, emits IPC
#             events (parallel) or mutates %$verified_ref in place (serial).
#=============================================================================
sub download_and_verify {
    my ( $item, $emit, $parent_pid, $verified_ref, $should_stop ) = @_;
    return 130 if $should_stop && $should_stop->();
    my ( $url, $dest, $expected, $size ) = @{$item}{qw(url dest sha256 size)};
    my $part  = "$dest.part";
    my $name  = sanitize_print( basename($dest) );
    my $quiet = defined $emit ? 1 : 0;
    $verified_ref ||= {};

    # Structured IPC / console reporting closures
    my $emit_ev = sub {
        my ($ev) = @_;
        $emit->( encode_json($ev) ) if $emit;
    };
    my $say_phase = sub { $emit_ev->( { op => 'PHASE', phase => $_[0] } ); };
    my $say_warn  = sub {
        my $m = sanitize_print( $_[0] );
        $emit ? $emit_ev->( { op => 'WARN', msg => $m } ) : warn "!!  $m\n";
    };

    if ( -l $dest || -l $part ) {
        $say_warn->("Refusing to write through symlink for '$name'");
        return 1;
    }

    # Persist post-promotion stat fingerprint + expected SHA256 into ledger
    my $record_verified = sub {
        return unless $verify && $expected;
        my $post_st = file_stat_sig($dest) or return;
        my $sha     = lc($expected);
        my %rec =
          ( sha256 => $sha, map { $_ => $post_st->{$_} + 0 } @STAT_KEYS );
        if ($emit) {
            $emit_ev->( { op => 'VERIFIED', dest => $dest, %rec } );
        }
        else {
            $verified_ref->{$dest} = \%rec;
        }
    };
    my $skip_ok = sub {
        my ( $reason, $do_record ) = @_;
        unlink $part         if -f $part && !-l $part;
        $record_verified->() if $do_record;
        $emit
          ? $emit_ev->( { op => 'SKIP', reason => $reason } )
          : print "==> [SKIP $reason] $name\n";
        return 0;
    };

    # Phase 1: Inspect existing final file against cached ledger or full hash
    if ( -f $dest ) {
        $say_phase->('CHECK');
        my $st       = file_stat_sig($dest);
        my $local_sz = $st ? $st->{size} : ( file_size($dest) // 0 );

        if ( $verify && $expected ) {
            my $rec = $verified_ref->{$dest};
            my $ledger_ok =
              (      $st
                  && ref($rec) eq 'HASH'
                  && defined( $rec->{sha256} )
                  && lc( $rec->{sha256} ) eq lc($expected)
                  && ( !defined($size) || $local_sz == $size )
                  && 4 == grep { defined $rec->{$_} && $st->{$_} == $rec->{$_} }
                  @STAT_KEYS );
            return $skip_ok->('cached-sha256') if $ledger_ok;
            my $cur_sha =
              ( !defined($size) || $local_sz == $size )
              ? file_sha256( $dest, $should_stop )
              : '';
            return 130                      if $should_stop && $should_stop->();
            return $skip_ok->( 'valid', 1 ) if $cur_sha eq lc($expected);
        }
        else {
            my $remote_sz =
              defined($size) ? $size : remote_url_size( $url, $should_stop );
            return 130 if $should_stop && $should_stop->();
            return $skip_ok->('size-match')
              if defined($remote_sz) && $local_sz == $remote_sz;
        }

        # DEFENSIVE: If a prior external tool left an incomplete <dest> with no
        # .part file, salvage its prefix bytes as <dest>.part for Round 1 '-C -'
        if (   defined($size)
            && $size > 0
            && $local_sz > 0
            && $local_sz < $size
            && !-e $part )
        {
            atomic_replace( $dest, $part ) or unlink $dest;
        }
        else {
            $say_warn->( "[CORRUPT/STALE] $name ("
                  . fmt_size($local_sz)
                  . ") — deleting before re-download" );
            unlink $dest;
        }
    }

    # Phase 2: Two-round staging to .part (Round 1: resume; Round 2: clean)
    for my $round ( 1 .. 2 ) {
        return 130 if $should_stop && $should_stop->();
        my $part_sz = file_size($part);
        if ( $round > 1 && defined $part_sz ) {
            unlink $part;
        }
        elsif ( defined($part_sz) && defined($size) && $part_sz > $size ) {
            $say_warn->( "[OVERSIZED PART] $name ("
                  . fmt_size($part_sz) . " > "
                  . fmt_size($size)
                  . ") — restarting from byte 0" );
            unlink $part;
        }

        my $rc         = 1;
        my $use_resume = ( $round == 1 ) ? 1 : 0;
        for my $attempt ( 1 .. $retries ) {
            _exit(143) if $parent_pid && $CAN_FORK && getppid() != $parent_pid;
            return 130 if $should_stop && $should_stop->();

            my $cur_sz = file_size($part);
            if ( defined($cur_sz) && defined($size) ) {
                if ( $cur_sz > $size ) {
                    unlink $part;
                    $use_resume = 0;
                }
                elsif ( $cur_sz == $size ) {
                    $rc = 0;
                    last;
                }
            }

            my $phase =
              $round == 1
              ? ( $attempt == 1 ? 'DL'    : "RETRY $attempt/$retries" )
              : ( $attempt == 1 ? 'RE-DL' : "RE-DL $attempt/$retries" );
            $say_phase->($phase);
            print
"==> Downloading $dest (round $round, attempt $attempt/$retries)\n"
              unless $quiet;

            $rc = run_curl( $url, $part, $use_resume, $quiet, $parent_pid,
                $should_stop );

            # DEFENSIVE: Abort before range-error .part deletion or backoff
            # sleep if Ctrl-C/SIGTERM arrived on Windows or POSIX serial mode.
            return 130 if $should_stop && $should_stop->();
            if ( !$IS_WIN ) {
                my $sig = $rc & 127;
                return 128 + $sig if $sig == 2 || $sig == 15 || $sig == 1;
            }
            last if $rc == 0;

            # DEFENSIVE: curl exit 33 (HTTP range error) or 22 (HTTP >= 400,
            # e.g. 416 Range Not Satisfiable) means .part cannot be resumed;
            # discard .part so the next attempt restarts cleanly at byte 0.
            my $code = $rc >> 8;
            if ( $use_resume && ( $code == 33 || $code == 22 ) ) {
                unlink $part if -f $part;
                $use_resume = 0;
            }
            if ( $attempt < $retries ) {
                my $delay = retry_delay($attempt);
                $say_warn->(
"[RETRY $attempt/$retries] $name (curl exit $code); waiting ${delay}s..."
                );
                return 130 if interruptible_sleep( $delay, $should_stop );
            }
        }
        return ( ( $rc >> 8 ) || 1 ) if $rc != 0;

        my $mismatch = sub {
            my ( $prefix, $r2_msg, $code ) = @_;
            $say_warn->(
                "$prefix — "
                  . (
                    $round == 1
                    ? "deleting .part and re-downloading..."
                    : $r2_msg
                  )
            );
            unlink $part if -f $part;
            return $code;
        };

        # Verify exact byte count, then cryptographic SHA256 before promotion
        if ( defined($size) ) {
            my $got_sz = file_size($part) // -1;
            if ( $got_sz != $size ) {
                my $c = $mismatch->(
                    "[SIZE MISMATCH] $name (got $got_sz B, expected $size B)",
                    "failed after re-download", 3
                );
                return $c if $round == 2;
                next;
            }
        }

        if ( $verify && $expected ) {
            $say_phase->('VERIFY');
            my $actual = file_sha256( $part, $should_stop );

            # DEFENSIVE: Never treat an interrupted hash read as a mismatch
            # that unlinks a freshly downloaded multi-gigabyte .part file.
            return 130 if $should_stop && $should_stop->();
            if ( $actual ne lc($expected) ) {
                my $c = $mismatch->(
                    "[SHA256 MISMATCH] $name (got $actual, expected $expected)",
                    "still mismatched after re-download",
                    2
                );
                return $c if $round == 2;
                next;
            }
            print "==> [OK sha256] $name\n" unless $quiet;
        }

        if ( !atomic_replace( $part, $dest ) ) {
            $say_warn->("rename '$part' -> '$dest' failed: $!");
            return 1;
        }
        $record_verified->();
        return 0;
    }

    return 1;
}

=for concurrency
download_batch() coordinates up to $max_workers forked POSIX download workers
(falling back cleanly to serial execution on MSWin32 even when --parallel > 1).
Six invariants keep both parallel and serial execution race- and signal-safe:
(1) destination paths are deduplicated up front so workers never contend on the
same .part file; (2) each POSIX worker streams newline-delimited JSON events
over a dedicated pipe, and VERIFIED records are accepted only when $ev->{dest}
matches that worker's assigned $w->{item}{dest}; (3) BOTH child and parent call
POSIX::setpgid() so kill('TERM', -$pid, $pid) reliably reaches both the worker
and its grandchild curl process regardless of scheduler ordering after fork();
(4) forked children close $models_lock_fh and sibling pipes so lock/EOF
lifetimes stay owned exclusively by the supervisor; (5) SIGWINCH and
INT/TERM/HUP/BREAK handlers touch only lexical flags while localizing ($!, $?),
deferring all process teardown and .verified_hashes.json atomic flushes to the
main loop; and (6) in serial/MSWin32 mode, $should_stop propagates into P_NOWAIT
WNOHANG curl polling, 0.1s-sliced backoff sleeps, and 1 MiB chunked SHA256
reads so Ctrl-C terminates curl.exe immediately without retrying or unlinking
partial .part files.

=cut

#=============================================================================
# SUBROUTINE: download_batch
# PURPOSE:    Dispatch a queue of download items across a serial loop or a
#             multiplexed POSIX worker pool with live ANSI progress bars and
#             periodic + interrupt-safe .verified_hashes.json persistence.
# ARGS:       $queue_ref   (arrayref) - Queue item hashrefs to process.
#             $max_workers (integer)  - Max concurrent workers (>= 1).
#             $label       (string)   - Batch label for logs/dashboard header.
# RETURNS:    List of failed queue item hashrefs (empty if all succeeded).
# THROWS:     Dies if --fail-fast is set and an item fails, or pipe/fork fails;
#             exits 130 (SIGINT) or 143 (SIGTERM/HUP/BREAK) on signal stop.
# SIDE FX:    Spawns/reaps workers, updates terminal, writes weights & ledger.
#=============================================================================
sub download_batch {
    my ( $queue_ref, $max_workers, $label ) = @_;
    return () unless @$queue_ref;

    # DEFENSIVE: Deduplicate target paths so parallel workers can never race
    # on identical <dest>.part files if two YAML entries reference one weight.
    my ( @queue, %seen_dest );
    for my $item (@$queue_ref) {
        my $d = $item->{dest};
        if ( $seen_dest{$d}++ ) {
            warn "!!  [WARN] Duplicate destination skipped: "
              . sanitize_print($d) . "\n";
            next;
        }
        push @queue, $item;
    }
    return () unless @queue;

    $label ||= 'Batch';
    if ( !$CAN_FORK && $max_workers > 1 ) {
        print
"==> [$label] Note: POSIX fork unavailable on $^O; running serially.\n";
        $max_workers = 1;
    }
    my $use_dashboard = ( $CAN_FORK && $progress && ansi_ok() ) ? 1 : 0;
    my @trap_sigs     = grep { exists $SIG{$_} } qw(INT TERM HUP BREAK);
    my @failed;

    # Load .verified_hashes.json once per batch and flush every ~30s / on exit
    my $ledger_file =
      ( defined $models_dir && length $models_dir )
      ? File::Spec->catfile( $models_dir, '.verified_hashes.json' )
      : '';
    my %verified_ledger   = %{ load_verified_ledger($ledger_file) };
    my $ledger_dirty      = 0;
    my $last_ledger_flush = time();

    my $flush_ledger = sub {
        return unless $ledger_dirty && $ledger_file;
        save_verified_ledger( $ledger_file, \%verified_ledger );
        $ledger_dirty      = 0;
        $last_ledger_flush = time();
    };

    # Serial execution path (MSWin32, or 1 worker without live ANSI dashboard)
    if ( !$CAN_FORK || ( !$use_dashboard && $max_workers <= 1 ) ) {
        my $stop_sig    = '';
        my $should_stop = sub { length($stop_sig) ? 1 : 0 };

        # DEFENSIVE: Signal handler sets a lexical flag only (preserving the
        # first signal via ||=) and localizes ($!, $?) so JSON/tempfile writes
        # never execute re-entrantly inside an asynchronous signal handler.
        my $sig_flag = sub {
            local ( $!, $? );
            $stop_sig ||= ( $_[0] || 'INT' );
        };
        local @SIG{@trap_sigs} = ($sig_flag) x scalar(@trap_sigs);    # Slice

        my $handle_serial_stop = sub {
            return unless length $stop_sig;
            my $saved = ( $ledger_dirty && $ledger_file ) ? 1 : 0;
            $flush_ledger->();
            warn "\n!!  Caught SIG$stop_sig; "
              . ( $saved ? "saved verified hash cache and " : "" )
              . "preserved .part files for --resume.\n";
            exit( $stop_sig eq 'INT' ? 130 : 143 );
        };

        for my $item (@queue) {
            $handle_serial_stop->();
            make_path( dirname( $item->{dest} ) );
            my $prev_rec = $verified_ledger{ $item->{dest} };
            my $rc =
              download_and_verify( $item, undef, undef, \%verified_ledger,
                $should_stop );
            if (   !$IS_WIN
                && !length($stop_sig)
                && ( $rc == 130 || $rc == 143 || $rc == 129 ) )
            {
                $stop_sig =
                    $rc == 130 ? 'INT'
                  : $rc == 129 ? 'HUP'
                  :              'TERM';
            }
            if (
                   $rc == 0
                && $verified_ledger{ $item->{dest} }
                && (  !$prev_rec
                    || $verified_ledger{ $item->{dest} } != $prev_rec )
              )
            {
                $ledger_dirty = 1;
                $flush_ledger->() if ( time() - $last_ledger_flush ) >= 30;
            }
            $handle_serial_stop->();
            if ( $rc != 0 ) {
                warn
"!!  Download/verification failed for $item->{dest} (exit $rc)\n";
                push @failed, $item;
                if ($fail_fast) {
                    $flush_ledger->();
                    die "ERROR: Aborting (--fail-fast) on $item->{dest}\n";
                }
            }
        }
        $flush_ledger->();
        return @failed;
    }

    # Parallel / ANSI-dashboard POSIX worker pool setup
    my $total_files = scalar(@queue);
    my $total_bytes = 0;
    $total_bytes += ( $_->{size} || 0 ) for @queue;
    my ( $done_files, $done_bytes, $fail_count ) = ( 0, 0, 0 );

    print "==> [$label] Starting $total_files file(s) ("
      . fmt_size($total_bytes)
      . ") with $max_workers worker(s)\n";

    my ( %active, %pipe_owner );
    my @free_slots  = ( 1 .. $max_workers );
    my $sel         = IO::Select->new();
    my $cols        = $use_dashboard ? term_cols() : 100;
    my $drawn       = 0;
    my $parent_pid  = $$;
    my $winch_dirty = 0;
    my $stop_sig    = '';

    local $| = 1;    # Autoflush STDOUT so multi-line ANSI redraws are atomic

    # DEFENSIVE: Defer `tput cols` subprocess out of SIGWINCH so waitpid/$?
    # in the supervisor loop can never be clobbered asynchronously.
    local $SIG{WINCH} = sub { local ( $!, $? ); $winch_dirty = 1; }
      if $use_dashboard && exists $SIG{WINCH};

    my $cur_dl_bytes =
      sub { file_size("$_[0].part") // file_size( $_[0] ) // 0 };

    # Erase previously drawn dashboard block via ANSI cursor-up + clear-to-EOS
    my $clear_dash = sub {
        return unless $use_dashboard && $drawn > 0;
        print "\e[${drawn}A\r\e[J";
        $drawn = 0;
    };

    my $log_line = sub {
        my ( $text, $is_err ) = @_;
        $clear_dash->();
        $is_err ? warn "$text\n" : print "$text\n";
    };

    # Drain NDJSON frames from one worker pipe (bounded or until EOF on reap)
    my $drain_worker_pipe = sub {
        my ( $w, $all ) = @_;
        return if !$w || $w->{pipe_eof} || !$w->{pipe};
        my $single = IO::Select->new( $w->{pipe} );
        while ( $single->can_read(0) ) {
            my $n = sysread( $w->{pipe}, my $chunk, 4096 );
            if ( !defined $n || $n == 0 ) {
                my $fn = fileno( $w->{pipe} );
                delete $pipe_owner{$fn} if defined $fn;
                $sel->remove( $w->{pipe} );
                $w->{pipe_eof} = 1;
                last;
            }
            $w->{buf} .= $chunk;
            while ( $w->{buf} =~ s/^([^\n]*)\n// ) {
                local $@;
                my $ev;
                my $ok = eval { $ev = decode_json($1); 1 };
                next unless $ok && ref($ev) eq 'HASH';
                my $op = $ev->{op} // '';
                if ( $op eq 'PHASE' && defined $ev->{phase} ) {
                    $w->{phase} = sanitize_print( $ev->{phase} );
                }
                elsif ( $op eq 'SKIP' && defined $ev->{reason} ) {
                    $w->{skipped} = sanitize_print( $ev->{reason} );
                }

                # DEFENSIVE: Enforce $ev->{dest} eq $w->{item}{dest} + strict
                # hex/integer validation so a worker can only record a ledger
                # entry for the exact destination path assigned to it.
                elsif ( $op eq 'VERIFIED'
                    && defined $ev->{dest}
                    && $ev->{dest} eq $w->{item}{dest}
                    && defined $ev->{sha256}
                    && $ev->{sha256} =~ /^[0-9a-fA-F]{64}$/
                    && 4 == grep { defined $ev->{$_} && $ev->{$_} =~ /^-?\d+$/ }
                    @STAT_KEYS )
                {
                    $verified_ledger{ $ev->{dest} } = {
                        sha256 => lc( $ev->{sha256} ),
                        map { $_ => $ev->{$_} + 0 } @STAT_KEYS
                    };
                    $ledger_dirty = 1;
                }
                elsif ( $op eq 'WARN' && defined $ev->{msg} ) {
                    $log_line->( "!!  " . sanitize_print( $ev->{msg} ), 1 );
                }
            }
            last unless $all;
        }
    };

    # Flush remaining worker pipe bytes and release IO::Select descriptor
    my $cleanup_worker = sub {
        my ($w) = @_;
        return unless $w;
        $drain_worker_pipe->( $w, 1 );
        if ( my $p = delete $w->{pipe} ) {
            my $fn = fileno($p);
            delete $pipe_owner{$fn} if defined $fn;
            $sel->remove($p) unless $w->{pipe_eof};
            close $p;
        }
    };

    # Gracefully signal worker process groups (-$pid), escalate to SIGKILL
    # after 1.5s if needed, flush verified ledger, and exit with 130/143
    my $kill_all_workers = sub {
        my $sig_name = $_[0] || 'INT';
        $clear_dash->();
        for my $pid ( keys %active ) {
            kill 'TERM', -$pid, $pid;    # -$pid signals entire worker pgrp
        }
        my $deadline = time() + 1.5;
        while ( %active && time() < $deadline ) {
            for my $pid ( keys %active ) {
                $cleanup_worker->( delete $active{$pid} )
                  if waitpid( $pid, WNOHANG ) != 0;
            }
            sleep 0.05 if %active;
        }
        for my $pid ( keys %active ) {
            kill 'KILL', -$pid, $pid;
            waitpid( $pid, 0 );
            $cleanup_worker->( delete $active{$pid} );
        }
        my $saved = ( $ledger_dirty && $ledger_file ) ? 1 : 0;
        $flush_ledger->();
        warn "\n!!  Caught SIG$sig_name; stopped all workers & curl children ("
          . ( $saved ? "verified hash cache saved; " : "" )
          . ".part files preserved for --resume).\n";
        exit( $sig_name eq 'INT' ? 130 : 143 );
    };
    my $sig_flag = sub {
        local ( $!, $? );
        $stop_sig ||= ( $_[0] || 'INT' );
    };
    local @SIG{@trap_sigs} = ($sig_flag) x scalar(@trap_sigs);

    # Compute 5-second sliding-window transfer rates and redraw ANSI dashboard
    my $render_dash = sub {
        return unless $use_dashboard;
        my $now    = time();
        my $bar_w  = $cols >= 112 ? 18 : ( $cols >= 92 ? 14 : 10 );
        my $name_w = $cols >= 112 ? 30 : ( $cols >= 92 ? 22 : 16 );
        my ( $active_bytes, $total_rate ) = ( 0, 0 );
        my @rows;

        for my $w ( sort { $a->{slot} <=> $b->{slot} } values %active ) {
            my $item  = $w->{item};
            my $dest  = $item->{dest};
            my $sz    = $item->{size} || 0;
            my $cur   = $cur_dl_bytes->($dest);
            my $phase = $w->{phase} || 'INIT';

            my $rate = 0;
            if ( $phase =~ /^(?:DL|RETRY|RE-DL)/ ) {
                my $samps = $w->{samples};

                # Reset window if .part was unlinked/restarted at byte 0
                @$samps = () if @$samps && $cur < $samps->[-1][1];
                push @$samps, [ $now, $cur ];
                shift @$samps
                  while @$samps > 2 && ( $now - $samps->[0][0] ) > 5.0;
                my ( $dt, $db ) =
                  ( $now - $samps->[0][0], $cur - $samps->[0][1] );
                $rate = ( $dt >= 0.2 && $db > 0 ) ? ( $db / $dt ) : 0;
            }

            $active_bytes += ( $sz > 0 && $cur > $sz ) ? $sz : $cur;
            $total_rate   += $rate;

            my $tag = sprintf( 'W%d %-6s', $w->{slot}, substr( $phase, 0, 6 ) );
            my $nm =
              sprintf( "%-${name_w}s", short_name( basename($dest), $name_w ) );

            my $line;
            if ( $phase eq 'VERIFY' || $phase eq 'CHECK' ) {
                my $lbl =
                  $phase eq 'VERIFY'
                  ? 'verifying sha256...'
                  : 'checking existing...';
                $line = sprintf(
                    '  [%s] %s %s 100.0%% %9s  %s',
                    $tag, $nm,
                    fmt_bar( 100, $bar_w ),
                    fmt_size( $sz || $cur ), $lbl
                );
            }
            elsif ( $sz > 0 && $cur > $sz ) {
                $line = sprintf(
                    '  [%s] %s %s  OVER  %8s/%-8s %s  OVERSIZED',
                    $tag,           $nm,           fmt_bar( 100, $bar_w ),
                    fmt_size($cur), fmt_size($sz), fmt_rate($rate)
                );
            }
            elsif ( $sz > 0 ) {
                my $pct = ( $cur / $sz ) * 100;
                $pct = 99.9 if $pct >= 99.95 && $cur < $sz;
                my $eta =
                  $rate > 0 ? fmt_eta( ( $sz - $cur ) / $rate ) : '--:--';
                $line = sprintf(
                    '  [%s] %s %s %5.1f%% %8s/%-8s %s %6s',
                    $tag, $nm, fmt_bar( $pct, $bar_w ),
                    $pct, fmt_size($cur), fmt_size($sz), fmt_rate($rate), $eta
                );
            }
            else {
                my $pad = ' ' x ( $bar_w > 11 ? $bar_w - 11 : 0 );
                $line =
                  sprintf( '  [%s] %s [downloading%s]   ---  %9s %s  --:--',
                    $tag, $nm, $pad, fmt_size($cur), fmt_rate($rate) );
            }
            push @rows, fit_line( $line, $cols );
        }

        my $overall_done = $done_bytes + $active_bytes;
        my $overall_pct =
          $total_bytes > 0
          ? ( ( $overall_done / $total_bytes ) * 100 )
          : ( ( $done_files / $total_files ) * 100 );
        $overall_pct = 99.9
          if $overall_pct >= 99.95 && $done_files < $total_files;
        $overall_pct = 100 if $overall_pct > 100;
        my $overall_eta =
          (      $total_bytes > 0
              && $total_rate > 0
              && $total_bytes > $overall_done )
          ? fmt_eta( ( $total_bytes - $overall_done ) / $total_rate )
          : '--:--';
        my $fail_str = $fail_count ? " ($fail_count fail)" : '';

        my $header = sprintf(
            '%s %s %5.1f%% | %d/%d files%s | %s / %s | %s | ETA %s',
            $label,                  fmt_bar( $overall_pct, $bar_w + 2 ),
            $overall_pct,            $done_files,
            $total_files,            $fail_str,
            fmt_size($overall_done), fmt_size($total_bytes),
            fmt_rate($total_rate),   $overall_eta
        );

        $clear_dash->();
        my @lines = ( fit_line( $header, $cols ), @rows );
        print join( "\n", @lines ) . "\n";
        $drawn = scalar(@lines);
    };

    # Non-blockingly reap exited workers, drain final IPC events, and free slots
    my $reap_finished = sub {
        my $reaped = 0;
        while ( ( my $pid = waitpid( -1, WNOHANG ) ) > 0 ) {
            my $status = $?;
            my $w      = delete $active{$pid} or next;
            $reaped++;
            $cleanup_worker->($w);
            @free_slots = sort { $a <=> $b } ( @free_slots, $w->{slot} );

            my $item = $w->{item};
            my $dest = $item->{dest};
            $done_files++;

            if ( $status != 0 ) {
                $fail_count++;
                $log_line->(
                    sprintf( "!!  [FAIL exit=%d] %s", ( $status >> 8 ), $dest ),
                    1
                );
                push @failed, $item;
            }
            else {
                my $final_sz = $item->{size} // file_size($dest) // 0;
                $total_bytes += $final_sz if !defined( $item->{size} );
                $done_bytes  += $final_sz;
                my $tag =
                    $w->{skipped}                  ? "SKIP $w->{skipped}"
                  : ( $verify && $item->{sha256} ) ? 'DONE+VERIFIED'
                  :                                  'DONE';
                $log_line->(
                    sprintf(
                        "==> [%s] %s/%s (%s)",
                        $tag,            $item->{model_id},
                        basename($dest), fmt_size($final_sz)
                    ),
                    0
                );
            }
        }
        return $reaped;
    };

    # Main supervisor event loop: spawn workers, multiplex pipes, refresh UI
    my ( $idx, $last_render ) = ( 0, 0 );
    while ( $idx < @queue || %active ) {
        $kill_all_workers->($stop_sig) if length $stop_sig;
        if ($winch_dirty) {
            $cols        = term_cols();
            $winch_dirty = 0;
        }

        while ( $idx < @queue
            && scalar( keys %active ) < $max_workers
            && !( $fail_fast && @failed )
            && !length($stop_sig) )
        {
            my $item = $queue[ $idx++ ];
            make_path( dirname( $item->{dest} ) );

            pipe( my $rfh, my $wfh ) or die "ERROR: pipe() failed: $!\n";
            my $pid = fork();
            die "ERROR: fork() failed: $!\n" unless defined $pid;

            if ( $pid == 0 ) {

                # DEFENSIVE: Place worker into its own process group in BOTH
                # child and parent to close the fork-to-kill scheduling race,
                # restore default signal disposition, and close inherited lock
                # and sibling worker descriptors before running curl.
                eval { POSIX::setpgid( 0, 0 ) };
                @SIG{@trap_sigs} = ('DEFAULT') x scalar(@trap_sigs);
                close $rfh;
                close $models_lock_fh if $models_lock_fh;
                for my $other ( values %active ) {
                    close $other->{pipe} if $other->{pipe};
                }
                select( ( select($wfh), $| = 1 )[0] );    # Unbuffered IPC pipe
                my $rc =
                  download_and_verify( $item, sub { print $wfh "$_[0]\n"; },
                    $parent_pid, \%verified_ledger );
                close $wfh;
                _exit($rc);
            }

            eval { POSIX::setpgid( $pid, $pid ) };    # Dual parent setpgid
            close $wfh;
            my $slot = shift @free_slots;
            my $w    = {
                pid      => $pid,
                slot     => $slot,
                item     => $item,
                pipe     => $rfh,
                pipe_eof => 0,
                buf      => '',
                phase    => 'INIT',
                skipped  => '',
                samples  => [ [ time(), $cur_dl_bytes->( $item->{dest} ) ] ],
            };
            $active{$pid} = $w;
            $pipe_owner{ fileno($rfh) } = $w if defined fileno($rfh);
            $sel->add($rfh);
            $log_line->(
                sprintf(
                    "==> [START W%d] %s/%s",
                    $slot,
                    sanitize_print( $item->{model_id} ),
                    sanitize_print( basename( $item->{dest} ) )
                ),
                0
            ) unless $use_dashboard;
        }

        $kill_all_workers->($stop_sig) if length $stop_sig;
        if ( $sel->count() > 0 ) {
            for my $fh ( $sel->can_read(0.15) ) {
                my $fn = fileno($fh);
                $drain_worker_pipe->( $pipe_owner{$fn}, 0 )
                  if defined $fn && $pipe_owner{$fn};
            }
        }
        elsif (%active) {
            sleep 0.05;
        }

        $kill_all_workers->($stop_sig) if length $stop_sig;
        my $reaped = $reap_finished->();
        my $now    = time();
        $flush_ledger->()
          if $ledger_dirty && ( $now - $last_ledger_flush ) >= 30;
        if ( $use_dashboard && ( $reaped || ( $now - $last_render ) >= 0.25 ) )
        {
            $render_dash->();
            $last_render = $now;
        }

        last if $fail_fast && @failed && !%active;
    }

    $clear_dash->();
    print sprintf(
        "==> [$label] Complete: %d/%d file(s) succeeded (%s)%s\n",
        ( $done_files - $fail_count ),
        $total_files, fmt_size($done_bytes),
        ( $fail_count ? ", $fail_count failed" : '' )
    );
    $flush_ledger->();

    die "ERROR: Aborting (--fail-fast) after download failure.\n"
      if $fail_fast && @failed;
    return @failed;
}

#=============================================================================
# SUBROUTINE: filter_ggufs
# PURPOSE:    Filter remote file entries down to primary GGUF weights matching
#             quant_regex while excluding mmproj files and exclude_regex.
# ARGS:       $entries_ref (arrayref) - File hashrefs from hf_list_files_recursive.
#             $m           (hashref)  - Model catalog entry.
# RETURNS:    List of matching remote file hashrefs.
# THROWS:     Dies via compile_re() if quant_regex or exclude_regex is invalid.
# SIDE FX:    Reads package-scoped $defaults.
#=============================================================================
sub filter_ggufs {
    my ( $entries_ref, $m ) = @_;
    my $q_qr = compile_re( 'quant_regex',
        $m->{quant_regex} // $defaults->{quant_regex} // '(?i)\.gguf$' );
    my $ex_qr = compile_re( 'exclude_regex',
        $m->{exclude_regex} // $defaults->{exclude_regex} // '' );
    my @matched =
      grep { $_->{path} =~ $q_qr && $_->{path} !~ /mmproj/i } @$entries_ref;
    @matched = grep { $_->{path} !~ $ex_qr } @matched if defined $ex_qr;
    return @matched;
}

#=============================================================================
# SUBROUTINE: whisper_hf_spec
# PURPOSE:    Map a whisper model short name (e.g. 'large-v3-turbo' or
#             'small.en-tdrz') to its upstream Hugging Face repo and filename
#             so Whisper weights download via curl without bash/whisper.cpp.
# ARGS:       $m (hashref) - Whisper model catalog entry.
# RETURNS:    Two-element list: ($hf_repo, "ggml-<model>.bin").
# THROWS:     Dies via safe_name() if $m->{model} is missing or unsafe.
# SIDE FX:    None.
#=============================================================================
sub whisper_hf_spec {
    my ($m) = @_;
    my $mod = safe_name( $m->{model}, 'whisper model' );
    my $repo =
      ( $mod =~ /tdrz/ )
      ? 'akashmjn/tinydiarize-whisper.cpp'
      : 'ggerganov/whisper.cpp';
    return ( $repo, "ggml-$mod.bin" );
}

#=============================================================================
# SUBROUTINE: hf_repo_files
# PURPOSE:    Resolve primary and multimodal-projector remote file lists for
#             hf_snapshot, hf_gguf, and sd_flux catalog entries.
# ARGS:       $m (hashref) - Model catalog entry with 'repo' and 'kind'.
# RETURNS:    Two-element list of arrayrefs: (\@primary_files, \@mmproj_files).
# THROWS:     Dies on invalid regex or HF API failure.
# SIDE FX:    Queries Hugging Face tree API (memoized in %HF_TREE_CACHE).
#=============================================================================
sub hf_repo_files {
    my ($m) = @_;
    my @all = hf_list_files_recursive( $m->{repo} );
    return ( \@all, [] ) if $m->{kind} eq 'hf_snapshot';
    my @ggufs = filter_ggufs( \@all, $m );
    my $mm_qr = compile_re( 'mmproj', $m->{mmproj} // '' );
    my @mm    = defined($mm_qr) ? ( grep { $_->{path} =~ $mm_qr } @all ) : ();
    return ( \@ggufs, \@mm );
}

#=============================================================================
# SUBROUTINE: hf_queue_item
# PURPOSE:    Construct a normalized download queue item hashref for one file
#             inside a Hugging Face repository.
# ARGS:       $id    (scalar string) - Validated model ID.
#             $repo  (scalar string) - Validated Hugging Face 'org/name'.
#             $m_dir (scalar string) - Local model directory path.
#             $f     (hashref)       - Remote file entry ({ path, size, sha256 }).
# RETURNS:    Queue item hashref ({ model_id, url, dest, size, sha256 }).
# THROWS:     Dies via rel_to_local() if $f->{path} traverses or hits symlinks.
# SIDE FX:    Probes local path safety via rel_to_local().
#=============================================================================
sub hf_queue_item {
    my ( $id, $repo, $m_dir, $f ) = @_;
    return {
        model_id => $id,
        url      => "https://huggingface.co/$repo/resolve/main/"
          . uri_escape_path( $f->{path} ),
        dest   => rel_to_local( $m_dir, $f->{path} ),
        size   => $f->{size},
        sha256 => $f->{sha256},
    };
}

#=============================================================================
# SUBROUTINE: queue_gguf_files
# PURPOSE:    Append all matched GGUF files to @$queue_ref and select the
#             default quantization path for run_model.pl.
# ARGS:       $id        (scalar string) - Model ID.
#             $m         (hashref)       - Model catalog entry.
#             $m_dir     (scalar string) - Local model directory.
#             $ggufs_ref (arrayref)      - Non-empty list of GGUF file entries.
#             $queue_ref (arrayref)      - Download queue to append onto.
# RETURNS:    Local path string of the chosen default GGUF weight file.
# THROWS:     Dies on invalid default_quant regex or unsafe remote path.
# SIDE FX:    Appends items to @$queue_ref.
#=============================================================================
sub queue_gguf_files {
    my ( $id, $m, $m_dir, $ggufs_ref, $queue_ref ) = @_;
    my $def_qr       = compile_re( 'default_quant', $m->{default_quant} // '' );
    my $default_file = '';
    for my $f (@$ggufs_ref) {
        my $item = hf_queue_item( $id, $m->{repo}, $m_dir, $f );
        push @$queue_ref, $item;
        $default_file = $item->{dest}
          if !$default_file && defined($def_qr) && $f->{path} =~ $def_qr;
    }
    return $default_file || rel_to_local( $m_dir, $ggufs_ref->[0]{path} );
}

#=============================================================================
# SUBROUTINE: resolve_model
# PURPOSE:    Expand one ai_config.yaml model entry (whisper, hf_gguf,
#             sd_flux, sd_single, or hf_snapshot) into concrete download queue
#             items and register its launcher metadata in %$installed_ref.
# ARGS:       $m             (hashref)  - Model entry from ai_config.yaml.
#             $queue_ref     (arrayref) - Download queue to populate.
#             $installed_ref (hashref)  - Launcher catalog map to update.
# RETURNS:    Void.
# THROWS:     Dies on unsafe IDs/filenames/paths or unrecoverable API failure.
# SIDE FX:    Creates <--models-dir>/<id>, queries HF APIs, mutates refs.
#=============================================================================
sub resolve_model {
    my ( $m, $queue_ref, $installed_ref ) = @_;
    my $id    = safe_name( $m->{id}, 'model id' );
    my $m_dir = File::Spec->catdir( $models_dir, $id );
    make_path($m_dir);

    if ( $m->{kind} eq 'whisper' ) {
        my ( $repo, $fname ) = whisper_hf_spec($m);
        my ($hit) =
          grep { $_->{path} eq $fname } hf_list_files_recursive($repo);
        my $url =
          "https://huggingface.co/$repo/resolve/main/"
          . uri_escape_path($fname);
        push @$queue_ref,
          {
            model_id => $id,
            url      => $url,
            dest     => File::Spec->catfile( $m_dir, $fname ),
            size     => $hit ? $hit->{size}   : remote_url_size($url),
            sha256   => $hit ? $hit->{sha256} : '',
          };
    }
    elsif ( $m->{kind} eq 'hf_gguf' ) {
        my ( $ggufs, $mm ) = hf_repo_files($m);
        if ( !@$ggufs ) {
            warn "WARN: No GGUFs matched in "
              . sanitize_print( $m->{repo} )
              . "; skipping.\n";
            return;
        }
        my $default_file =
          queue_gguf_files( $id, $m, $m_dir, $ggufs, $queue_ref );
        my $mmproj_dest = '';
        for my $f (@$mm) {
            my $item = hf_queue_item( $id, $m->{repo}, $m_dir, $f );
            push @$queue_ref, $item;
            $mmproj_dest ||= $item->{dest};
        }
        $installed_ref->{$id} = {
            type    => 'llm',
            dir     => $m_dir,
            default => $default_file,
            mmproj  => $mmproj_dest,
            flags   => $m->{flags} // '-ngl 99 -fa on',
        };
    }
    elsif ( $m->{kind} eq 'sd_flux' ) {
        my ($ggufs) = hf_repo_files($m);
        return unless @$ggufs;
        my $default_unet =
          queue_gguf_files( $id, $m, $m_dir, $ggufs, $queue_ref );

        # Queue auxiliary VAE, CLIP-L, and T5-XXL encoder weights with lfs.oid
        my %aux;
        for my $spec (
            [ vae => 'ae.safetensors', $m->{vae_url}, $m->{vae_sha256} ],
            [
                clip_l => 'clip_l.safetensors',
                $m->{clip_l_url}, $m->{clip_l_sha256}
            ],
            [
                t5xxl => 't5xxl-Q4_K_M.gguf',
                $m->{t5xxl_url}, $m->{t5xxl_sha256}
            ],
          )
        {
            my ( $key, $fname, $url, $exp_sha ) = @$spec;
            my ( $sz, $sha ) = hf_resolve_url_meta( $url, $exp_sha );
            $aux{$key} = File::Spec->catfile( $m_dir, $fname );
            push @$queue_ref,
              {
                model_id => $id,
                url      => $url,
                dest     => $aux{$key},
                size     => $sz,
                sha256   => $sha,
              };
        }
        $installed_ref->{$id} = {
            type    => 'sd_flux',
            dir     => $m_dir,
            default => $default_unet,
            %aux,
            flags => $m->{flags} // '',
        };
    }
    elsif ( $m->{kind} eq 'sd_single' ) {
        my $fname = safe_filename( $m->{filename}, 'sd_single filename' );
        my $dest  = File::Spec->catfile( $m_dir, $fname );
        my ( $sz, $sha ) = hf_resolve_url_meta( $m->{model_url}, $m->{sha256} );
        push @$queue_ref,
          {
            model_id => $id,
            url      => $m->{model_url},
            dest     => $dest,
            size     => $sz,
            sha256   => $sha,
          };
        $installed_ref->{$id} = {
            type    => 'sd_single',
            default => $dest,
            flags   => $m->{flags} // '',
        };
    }
    elsif ( $m->{kind} eq 'hf_snapshot' ) {

        # Download full HF repo snapshot via resumable curl worker pool so
        # --skip-python works without huggingface_hub or hf_xet installed
        my ($all) = hf_repo_files($m);
        if ( !@$all ) {
            warn "WARN: No files found in snapshot repo "
              . sanitize_print( $m->{repo} )
              . "; skipping.\n";
            return;
        }
        push @$queue_ref,
          map { hf_queue_item( $id, $m->{repo}, $m_dir, $_ ) } @$all;
        $installed_ref->{$id} =
          { type => 'python', default => $m_dir, tier => $m->{tier} };
    }
}

#=============================================================================
# SUBROUTINE: file_stat_sig
# PURPOSE:    Capture a numeric (size, mtime, ctime, ino) stat fingerprint for
#             a regular non-symlink file to detect in-place modifications.
# ARGS:       $path (scalar string) - Local file path.
# RETURNS:    Hashref { size, mtime, ctime, ino }, or undef if missing/symlink.
# THROWS:     None.
# SIDE FX:    Calls lstat()/stat() on $path.
#=============================================================================
sub file_stat_sig {
    my ($path) = @_;
    return undef if !defined($path) || -l $path;
    my @st = stat($path) or return undef;
    return {
        size  => ( $st[7]  // 0 ) + 0,    # + 0 forces JSON integer encoding
        mtime => ( $st[9]  // 0 ) + 0,
        ctime => ( $st[10] // 0 ) + 0,
        ino   => ( $st[1]  // 0 ) + 0,
    };
}

#=============================================================================
# SUBROUTINE: load_verified_ledger
# PURPOSE:    Read a JSON state map (.verified_hashes.json or
#             .installed_catalog.json) safely without following symlinks.
# ARGS:       $path (scalar string) - JSON state file path.
# RETURNS:    Decoded hashref, or empty hashref {} if missing/corrupt/symlink.
# THROWS:     None (corrupt JSON degrades gracefully to empty cache {}).
# SIDE FX:    Reads $path in raw binary mode.
#=============================================================================
sub load_verified_ledger {
    my ($path) = @_;
    return {} unless defined $path && !-l $path && -f $path;
    open my $fh, '<:raw', $path or return {};
    local $/;
    my $raw = <$fh>;
    close $fh;
    return {} unless defined $raw && length $raw;
    local $@;
    my $data;
    my $ok = eval { $data = decode_json($raw); 1 };
    return ( $ok && ref($data) eq 'HASH' ) ? $data : {};
}

#=============================================================================
# SUBROUTINE: save_verified_ledger
# PURPOSE:    Atomically persist a JSON state map (.verified_hashes.json or
#             .installed_catalog.json) via O_EXCL sibling tempfile + rename.
# ARGS:       $path       (scalar string) - Destination JSON path.
#             $ledger_ref (hashref)       - Hashref payload to serialize.
# RETURNS:    Void (warns non-fatally if disk write or replacement fails).
# THROWS:     None.
# SIDE FX:    Creates parent directories, writes temp file, atomically renames.
#=============================================================================
sub save_verified_ledger {
    my ( $path, $ledger_ref ) = @_;
    return unless defined $path && length $path;
    if ( -l $path ) {
        warn "WARN: Refusing to overwrite symlink '$path'\n";
        return;
    }
    my $dir = dirname($path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;
    local $@;
    my ( $fh, $tmp );
    my $ok = eval {
        ( $fh, $tmp ) = tempfile( '.tmp.XXXXXXXX', DIR => $dir, UNLINK => 0 );
        1;
    };
    if ( !$ok ) {
        warn "WARN: Cannot create temp file in '$dir': $@\n";
        return;
    }
    binmode $fh;
    my $wrote  = print $fh encode_json($ledger_ref);
    my $closed = close $fh;
    if ( !$wrote || !$closed || !atomic_replace( $tmp, $path ) ) {
        warn "WARN: Cannot finalize '$path': $!\n";
        unlink $tmp;
    }
}

# Deep integrity audit (--verify-only): intentionally bypasses
# .verified_hashes.json to stream-hash every selected local file on disk
if ($verify_only) {
    has_tool('curl') or die "ERROR: 'curl' is required for --verify-only.\n";
    my %counts = ( PASS => 0, FAIL => 0, MISSING => 0, NO_HASH => 0 );

    printf "%-8s  %-22s  %s\n", "STATUS", "MODEL",  "FILE";
    printf "%-8s  %-22s  %s\n", "-" x 8,  "-" x 22, "-" x 55;

    # Compare single local file against expected LFS SHA256 (or fallback size)
    my $audit_file = sub {
        my ( $mid, $disp, $dest, $exp_sz, $exp_sha ) = @_;
        my $sz = file_size($dest);
        my $status =
          !defined($sz)
          ? 'MISSING'
          : !$exp_sha
          ? ( defined($exp_sz) && $sz != $exp_sz ? 'FAIL' : 'NO_HASH' )
          : ( file_sha256($dest) eq lc($exp_sha) ? 'PASS' : 'FAIL' );
        $counts{$status}++;
        printf "%-8s  %-22s  %s\n", $status, sanitize_print($mid),
          sanitize_print($disp);
    };

    for my $m ( grep { is_selected($_) } @MODELS ) {
        next unless $m->{kind} =~ /^(?:hf_gguf|sd_flux|sd_single|hf_snapshot)$/;
        my $mid   = safe_name( $m->{id}, 'model id' );
        my $m_dir = File::Spec->catdir( $models_dir, $mid );

        if ( $m->{kind} eq 'sd_single' ) {
            my $fname = safe_filename( $m->{filename}, 'sd_single filename' );
            my ( $sz, $sha ) =
              hf_resolve_url_meta( $m->{model_url}, $m->{sha256} );
            $audit_file->(
                $mid, $fname, File::Spec->catfile( $m_dir, $fname ),
                $sz,  $sha
            );
            next;
        }

        my ( $pri, $mm ) = hf_repo_files($m);
        for my $f ( @$pri, @$mm ) {
            $audit_file->(
                $mid,       $f->{path}, rel_to_local( $m_dir, $f->{path} ),
                $f->{size}, $f->{sha256}
            );
        }
        if ( $m->{kind} eq 'sd_flux' ) {
            for my $spec (
                [ 'ae.safetensors',     $m->{vae_url},    $m->{vae_sha256} ],
                [ 'clip_l.safetensors', $m->{clip_l_url}, $m->{clip_l_sha256} ],
                [ 't5xxl-Q4_K_M.gguf',  $m->{t5xxl_url},  $m->{t5xxl_sha256} ],
              )
            {
                my ( $fname, $url, $exp_sha ) = @$spec;
                next unless defined $url;
                my ( $sz, $sha ) = hf_resolve_url_meta( $url, $exp_sha );
                $audit_file->(
                    $mid, $fname, File::Spec->catfile( $m_dir, $fname ),
                    $sz,  $sha
                );
            }
        }
    }

    print "-" x 89 . "\n";
    printf "SUMMARY: PASS=%d | FAIL=%d | MISSING=%d | NO_HASH=%d\n",
      @counts{qw(PASS FAIL MISSING NO_HASH)};
    exit( ( $counts{FAIL} > 0 || $counts{MISSING} > 0 ) ? 1 : 0 );
}

# Read-only remote size accounting (--dry-run-size) via HF tree API + HEAD
if ($dry_run_size) {
    has_tool('curl') or die "ERROR: 'curl' is required for --dry-run-size.\n";
    my ( $grand_bytes, $grand_files ) = ( 0, 0 );

    printf "%-22s %-11s %6s  %11s  %s\n", "ID", "TIER", "FILES", "EXACT SIZE",
      "SOURCE";
    printf "%-22s %-11s %6s  %11s  %s\n", "-" x 22, "-" x 11, "-" x 6,
      "-" x 11, "-" x 38;

    for my $m ( grep { is_selected($_) } @MODELS ) {
        my ( $bytes, $files ) = ( 0, 0 );
        if ( $m->{kind} =~ /^(?:hf_gguf|sd_flux|hf_snapshot)$/ ) {
            my ( $pri, $mm ) = hf_repo_files($m);
            for my $f ( @$pri, @$mm ) { $bytes += $f->{size}; $files++; }
            if ( $m->{kind} eq 'sd_flux' ) {
                for my $u ( grep { defined }
                    @{$m}{qw(vae_url clip_l_url t5xxl_url)} )
                {
                    $bytes += remote_url_size($u) || 0;
                    $files++;
                }
            }
        }
        elsif ( $m->{kind} eq 'sd_single' ) {
            $bytes += remote_url_size( $m->{model_url} ) || 0;
            $files = 1;
        }
        elsif ( $m->{kind} eq 'whisper' ) {
            my ( $repo, $fname ) = whisper_hf_spec($m);
            $bytes +=
              remote_url_size( "https://huggingface.co/$repo/resolve/main/"
                  . uri_escape_path($fname) )
              || 0;
            $files = 1;
        }

        $grand_bytes += $bytes;
        $grand_files += $files;
        printf "%-22s %-11s %6d  %8.2f GB  %s\n",
          $m->{id}, $m->{tier}, $files, $bytes / ( 1024**3 ),
          ( $m->{repo} // $m->{model_url} // $m->{model} );
    }

    print "-" x 94 . "\n";
    my $gb = $grand_bytes / ( 1024**3 );
    my $tb = $gb >= 1024 ? sprintf( ' (%.2f TB)', $gb / 1024 ) : '';
    printf "TOTAL: %d files | %.2f GB%s\n", $grand_files, $gb, $tb;
    exit 0;
}

=for architecture
The main orchestration pipeline isolates environment provisioning failures from
weight archival. Unless --fail-fast is requested, missing build/Python tools or
failures in Stage 1 (C/C++ CMake builds) or Stage 2 (Python venv + pip) record
diagnostics in %failed_env, emit a warning, and still proceed to Stage 3 so
multi-hour model downloads complete and verify uninterrupted. When %failed_env
is non-empty, Stage 4 still persists verified models in .installed_catalog.json
but deliberately withholds run_model.pl and exits with status 1 (printing an
exact '--resume --skip-models' recovery command); conversely, an intentional
weights-only run (--skip-build --skip-python) exits cleanly with status 0 while
also skipping run_model.pl if no built engine or Python venv exists yet.

=cut

make_path( $base_dir, $models_dir );
$models_lock_fh = acquire_models_lock($models_dir) unless $skip_models;
my %failed_env;
my ( $can_build, $can_python ) = check_prereqs( \%failed_env );

# Stage 1: Clone/update and compile C/C++ inference engines (non-fatal default)
if ( !$skip_build && $can_build ) {
    for my $inf (@INFRA) {
        my $iname = eval { safe_name( $inf->{name}, 'infra name' ) };
        if ( !defined $iname ) {
            chomp( my $err = $@ || 'invalid infra name' );
            warn "!!  [ERROR] Skipping invalid infra entry: $err\n";
            $failed_env{'engine:invalid'} = $err;
            die "ERROR: Aborting (--fail-fast) on invalid infra entry.\n"
              if $fail_fast;
            next;
        }
        my $src   = File::Spec->catdir( $base_dir, $iname );
        my $build = File::Spec->catdir( $src,      'build' );

        if ( $resume && is_infra_built( $inf, $build ) ) {
            print "==> [RESUME] Skipping already-built engine: $iname\n";
            next;
        }

        local $@;
        my $ok = eval {
            my $repo_url = $inf->{repo} // '';
            die "Invalid infra repo URL '" . sanitize_print($repo_url) . "'\n"
              unless is_https_url($repo_url)
              || $repo_url =~ /^git\@[A-Za-z0-9._-]+:[A-Za-z0-9._\/-]+$/;

            # DEFENSIVE: Reject leading '-' in CMake targets and git revisions
            # so YAML strings cannot inject option flags into git or cmake.
            my @targets = @{ $inf->{targets} || [] };
            for my $t (@targets) {
                die "Unsafe cmake target '" . sanitize_print($t) . "'\n"
                  if !defined($t) || $t =~ /^-/ || $t =~ /[\x00-\x1f\x7f]/;
            }

            if ( -d File::Spec->catdir( $src, '.git' ) ) {
                if ( defined $inf->{rev} && length $inf->{rev} ) {
                    my $rev = $inf->{rev};
                    die "Unsafe git rev '" . sanitize_print($rev) . "'\n"
                      if $rev =~ /^-/ || $rev !~ /^[A-Za-z0-9._\/-]+$/;
                    run_cmd_retry( "git fetch $iname",
                        'git', '-C', $src, 'fetch', '--depth', '1', 'origin',
                        $rev );
                    run_cmd( 'git', '-C', $src, 'checkout', 'FETCH_HEAD' );
                }
                else {
                    run_cmd_retry( "git pull $iname",
                        'git', '-C', $src, 'pull', '--ff-only' );
                }
                run_cmd_retry( "git submodule $iname",
                    'git', '-C', $src, 'submodule', 'update', '--init',
                    '--recursive' )
                  if $inf->{recursive};
            }
            else {
                my @clone = ( 'git', 'clone', '--depth', '1' );
                push @clone, '--recursive' if $inf->{recursive};
                run_cmd_retry( "git clone $iname",
                    @clone, '--', $repo_url, $src );
                if ( defined $inf->{rev} && length $inf->{rev} ) {
                    my $rev = $inf->{rev};
                    die "Unsafe git rev '" . sanitize_print($rev) . "'\n"
                      if $rev =~ /^-/ || $rev !~ /^[A-Za-z0-9._\/-]+$/;
                    run_cmd_retry( "git fetch $iname",
                        'git', '-C', $src, 'fetch', '--depth', '1', 'origin',
                        $rev );
                    run_cmd( 'git', '-C', $src, 'checkout', 'FETCH_HEAD' );
                }
            }
            run_cmd( 'cmake', '-S', $src, '-B', $build,
                @{ $inf->{cmake} || [] } );
            my @build_cmd = (
                'cmake', '--build', $build, '--config', 'Release', '-j', $jobs
            );
            push @build_cmd, '--target', @targets if @targets;
            run_cmd(@build_cmd);
            write_stamp( File::Spec->catfile( $build, '.build_ok' ) );
            1;
        };
        if ( !$ok ) {
            chomp( my $err = $@ || 'unknown error' );
            warn "!!  [ERROR] Engine '$iname' build failed (non-fatal): $err\n";
            $failed_env{"engine:$iname"} = $err;
            die "ERROR: Aborting (--fail-fast) after engine build failure.\n"
              if $fail_fast;
        }
    }
}

# Stage 2: Provision Python virtual environment and wheels (non-fatal default)
if ( !$skip_python && %$py_cfg && $can_python ) {
    if ( $resume && is_venv_ready() ) {
        print
          "==> [RESUME] Skipping already-provisioned Python venv: $venv_dir\n";
    }
    else {
        local $@;
        my $ok = eval {

            # DEFENSIVE: Reject leading '-' and control chars in package specs
            # and pass '--' to pip so specs cannot inject pip CLI flags.
            my $check_pkgs = sub {
                for my $p (@_) {
                    die "Unsafe pip package spec '"
                      . sanitize_print($p) . "'\n"
                      if !defined($p)
                      || !length($p)
                      || $p =~ /^-/
                      || $p =~ /[\x00-\x1f\x7f]/;
                }
            };
            my $vpy = venv_exe('python');
            if ( !is_exe($vpy) ) {
                run_cmd( find_system_python() || 'python3',
                    '-m', 'venv', $venv_dir );
                $vpy = venv_exe('python');
            }
            run_cmd_retry( 'pip upgrade',
                $vpy, '-m', 'pip', 'install', '--upgrade', 'pip' );
            if ( @{ $py_cfg->{torch_pkgs} || [] } ) {
                $check_pkgs->( @{ $py_cfg->{torch_pkgs} } );
                my @cmd = ( $vpy, '-m', 'pip', 'install' );
                if ( $py_cfg->{index_url} ) {
                    die "Invalid python.index_url\n"
                      unless is_https_url( $py_cfg->{index_url} );
                    push @cmd, ( '--index-url', $py_cfg->{index_url} );
                }
                push @cmd, '--', @{ $py_cfg->{torch_pkgs} };
                run_cmd_retry( 'pip torch', @cmd );
            }
            if ( @{ $py_cfg->{extra_pkgs} || [] } ) {
                $check_pkgs->( @{ $py_cfg->{extra_pkgs} } );
                run_cmd_retry( 'pip extra',
                    $vpy, '-m', 'pip', 'install', '--',
                    @{ $py_cfg->{extra_pkgs} } );
            }
            write_stamp( File::Spec->catfile( $venv_dir, '.venv_ok' ) );
            1;
        };
        if ( !$ok ) {
            chomp( my $err = $@ || 'unknown error' );
            warn
              "!!  [ERROR] Python venv provisioning failed (non-fatal): $err\n";
            $failed_env{'python-venv'} = $err;
            die "ERROR: Aborting (--fail-fast) after Python venv failure.\n"
              if $fail_fast;
        }
    }
}

# Stage 3: Resolve catalog entries, download & SHA256-verify weights, and run
# automatic end-of-batch cooldown retry passes (capped at 2 workers)
my ( %installed, %failed_models, @download_queue, @failed_resolve );

if ( !$skip_models ) {
    my $resolve_batch = sub {
        my ( $models_ref, $q_ref, $tag, $die_fast ) = @_;
        my @still_failed;
        for my $m (@$models_ref) {
            local $@;
            my $ok = eval { resolve_model( $m, $q_ref, \%installed ); 1 };
            if ( !$ok ) {
                chomp( my $err = $@ || 'unknown error' );
                warn "!!  [$tag] Model '"
                  . sanitize_print( $m->{id} )
                  . "' resolution failed: $err\n";
                push @still_failed, { model => $m, error => $err };
                die "ERROR: Aborting (--fail-fast).\n" if $die_fast;
            }
        }
        return @still_failed;
    };

    @failed_resolve = $resolve_batch->(
        [ grep { is_selected($_) } @MODELS ],
        \@download_queue, 'ERROR', $fail_fast
    );

    my @failed_items = download_batch( \@download_queue, $parallel, 'Overall' );

    # Retry transient CDN/API failures after --retry-wait at <= 2 workers
    if (  !$fail_fast
        && $retry_passes > 0
        && ( @failed_resolve || @failed_items ) )
    {
        for my $pass ( 1 .. $retry_passes ) {
            last unless @failed_resolve || @failed_items;
            printf
"\n==> [END-OF-BATCH RETRY PASS %d/%d] %d file(s), %d API resolution(s) remaining.\n",
              $pass, $retry_passes, scalar(@failed_items),
              scalar(@failed_resolve);
            if ( $retry_wait > 0 ) {
                print "==> Waiting ${retry_wait}s before retry pass $pass...\n";
                sleep $retry_wait;
            }

            my @retry_queue = @failed_items;
            @failed_items   = ();
            @failed_resolve = $resolve_batch->(
                [ map { $_->{model} } @failed_resolve ],
                \@retry_queue, "RETRY PASS $pass ERROR", 0
            ) if @failed_resolve;

            if (@retry_queue) {
                my $rw = $parallel > 2 ? 2 : $parallel;
                @failed_items =
                  download_batch( \@retry_queue, $rw,
                    "Retry $pass/$retry_passes" );
            }
        }
    }

    # Summarize unresolved failures and prune incomplete models from %installed
    for my $r (@failed_resolve) {
        $failed_models{ $r->{model}{id} } = "resolution failed: $r->{error}";
    }
    my %failed_by_model;
    push @{ $failed_by_model{ $_->{model_id} } }, basename( $_->{dest} )
      for @failed_items;
    for my $id ( keys %failed_by_model ) {
        my @files = @{ $failed_by_model{$id} };
        my $summary =
          @files <= 3
          ? join( ', ', @files )
          : join( ', ', @files[ 0 .. 2 ] ) . ' (+' . ( @files - 3 ) . ' more)';
        $failed_models{$id} = "failed file(s): $summary";

        # DEFENSIVE: Never register a partial hf_snapshot ('python') or an
        # LLM/FLUX/SDXL entry missing its primary or auxiliary weight files.
        if ( my $inst = $installed{$id} ) {
            delete $installed{$id}
              if $inst->{type} eq 'python'
              || grep { $inst->{$_} && !-f $inst->{$_} }
              qw(default vae clip_l t5xxl);
        }
    }
}

=for security
Stage 4 merges newly verified models into .installed_catalog.json and
atomically generates <--dir>/run_model.pl only when environment stages
succeeded and a local runtime exists. Code generation enforces five safety
contracts: (1) %CATALOG entries admit only non-ref scalar keys listed in
@CATALOG_KEYS and serialize every key and value through perl_sq() so no '$' or
'@' interpolation can occur; (2) runtime YAML flags are tokenized with
Text::ParseWords::shellwords() (preserving quoted MoE tensor overrides like
'-ot ".ffn_.*_exps.=CPU"') and executed via indirect-object exec()/system()
without a shell; (3) llama-server binds to 127.0.0.1 loopback by default and
validates HOST (no whitespace/control/leading '-') and PORT (1..65535);
(4) sd-cli treats the argument after "prompt" as an output PNG path only when
non-empty and not starting with '-', forwarding trailing '--steps'/'--seed'
flags cleanly; and (5) launch() uses exec() on POSIX to replace the process in
place and foreground system() on MSWin32 (where Perl exec() spawns an
asynchronous background child and returns immediately to cmd.exe/PowerShell).

=cut

# Stage 4: Merge .installed_catalog.json and conditionally emit run_model.pl
my $launcher    = File::Spec->catfile( $base_dir, 'run_model.pl' );
my $state_file  = File::Spec->catfile( $base_dir, '.installed_catalog.json' );
my $has_runtime = 1;
if ( $skip_build && $skip_python && ( @INFRA || %$py_cfg ) ) {
    my $any_engine = grep {
        is_infra_built( $_,
            File::Spec->catdir( $base_dir, $_->{name}, 'build' ) )
    } @INFRA;
    $has_runtime = ( $any_engine || ( %$py_cfg && is_venv_ready() ) ) ? 1 : 0;
}

# Merge previous + current installed catalog and prune entries deleted on disk
my $catalog;
if ( !$skip_models || ( !%failed_env && $has_runtime && !-f $launcher ) ) {
    my $raw_cat = load_verified_ledger($state_file);
    $catalog = {};
    for my $id ( keys %$raw_cat ) {
        my $e = $raw_cat->{$id};
        next unless ref($e) eq 'HASH';
        $catalog->{$id} = {
            map  { $_ => $e->{$_} }
            grep { defined $e->{$_} && !ref( $e->{$_} ) } @CATALOG_KEYS
        };
    }
    for my $id ( keys %installed ) {
        my $e = $installed{$id};
        $catalog->{$id} = {
            map  { $_ => $e->{$_} }
            grep { defined $e->{$_} && !ref( $e->{$_} ) } @CATALOG_KEYS
        };
    }
    for my $id ( keys %$catalog ) {
        my $def = $catalog->{$id}{default};
        delete $catalog->{$id} if defined $def && !-e $def;
    }
    save_verified_ledger( $state_file, $catalog );
}

if (%failed_env) {
    print "\n==> Weights stored in: $models_dir\n" unless $skip_models;
    print
"==> Skipping launcher generation ($launcher): environment setup had failure(s).\n";
}
elsif ( !$has_runtime ) {
    print "\n==> Weights stored in: $models_dir\n" unless $skip_models;
    print
"==> Skipping launcher generation ($launcher): weights-only run with no built engines or Python venv.\n";
}
elsif ( $skip_models && -f $launcher ) {
    print
      "\n==> Done. Preserved existing launcher: $launcher (--skip-models)\n";
}
else {
    die "ERROR: Refusing to overwrite symlink '$launcher'\n" if -l $launcher;
    my $llama_bin =
      resolve_engine_bin( File::Spec->catdir( $base_dir, 'llama.cpp', 'build' ),
        'llama-server' );
    my $sd_bin = resolve_engine_bin(
        File::Spec->catdir( $base_dir, 'stable-diffusion.cpp', 'build' ),
        'sd-cli' );
    my $vpy = venv_exe('python');

    # Stage run_model.pl in $base_dir, chmod 0755, and atomically promote
    my ( $lfh, $ltmp ) =
      tempfile( '.run_model.tmp.XXXXXXXX', DIR => $base_dir, UNLINK => 0 );
    binmode $lfh;
    my $ok_w = 1;
    $ok_w &&=
        printf $lfh "#!/usr/bin/env perl\nuse strict;\nuse warnings;\n"
      . "use File::Find qw(find);\nuse File::Spec;\n"
      . "use Text::ParseWords qw(shellwords);\n"
      . "my \$llama_bin = %s;\nmy \$sd_bin    = %s;\nmy \$venv_py   = %s;\n"
      . "my %%CATALOG = (\n",
      perl_sq($llama_bin), perl_sq($sd_bin), perl_sq($vpy);

    for my $id ( sort keys %$catalog ) {
        my $e = $catalog->{$id};
        next unless ref($e) eq 'HASH';
        my @pairs =
          map { perl_sq($_) . ' => ' . perl_sq( $e->{$_} ) }
          grep { defined $e->{$_} && !ref( $e->{$_} ) } @CATALOG_KEYS;
        $ok_w &&= printf $lfh "    %s => { %s },\n", perl_sq($id),
          join( ', ', @pairs );
    }
    $ok_w &&= print $lfh <<'EOF';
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
EOF
    my $closed = close $lfh;
    chmod 0755, $ltmp unless $IS_WIN;
    if ( !$ok_w || !$closed || !atomic_replace( $ltmp, $launcher ) ) {
        unlink $ltmp;
        die "Cannot finalize $launcher: $!\n";
    }

    print
      "\n==> Weights stored in: $models_dir\n==> Launcher updated: $launcher\n";
}

# Stage 5: Emit consolidated failure report, exact --resume command, and exit 1
if ( %failed_env || %failed_models ) {
    my $inv = $IS_WIN ? "perl $0" : $0;
    my $sep = "=" x 78;
    my $msg = "\n$sep\n";

    if (%failed_env) {
        my @ek = sort keys %failed_env;
        $msg .=
            "WARNING: "
          . scalar(@ek)
          . " environment setup stage(s) failed (run_model.pl was NOT generated):\n"
          . join( '', map { "  - $_: $failed_env{$_}\n" } @ek );
        $msg .= "\nModel weight downloads still completed successfully.\n"
          if !$skip_models && !%failed_models;
    }

    if (%failed_models) {
        my @ids = sort keys %failed_models;
        $msg .=
            ( %failed_env ? "\n" : "" )
          . "WARNING: "
          . scalar(@ids)
          . " model(s) still failed after $retries inline retries and $retry_passes retry pass(es):\n"
          . join( '', map { "  - $_: $failed_models{$_}\n" } @ids );
    }

    $msg .= "\nAll downloaded weights and completed stages were preserved.\n";
    if ( %failed_env && !%failed_models ) {
        $msg .=
"Once build tools / Python issues are resolved, finish environment setup\n"
          . "and generate run_model.pl without re-downloading models:\n"
          . "  $inv --config $config_file --dir $base_dir --models-dir $models_dir --resume --skip-models\n";
    }
    elsif (%failed_models) {
        my @ids = sort keys %failed_models;
        my $hint =
          %failed_env
          ? "To finish environment setup and retry the failed model(s):\n"
          : "To retry only the failed model(s) without rebuilding engines or venv:\n";
        $msg .=
            $hint
          . "  $inv --config $config_file --dir $base_dir --models-dir $models_dir --resume --models "
          . join( ',', @ids ) . "\n";
    }
    warn "$msg$sep\n";
    exit 1;
}

print "==> All selected stages completed successfully.\n";

__END__

=head1 NAME

setup_ai.pl - Cross-OS local AI build orchestrator, resumable SHA256 model downloader, and launcher generator

=head1 VERSION

This documentation refers to C<setup_ai.pl> (SaveTheModels) version 1.0 (2026).

=head1 USAGE

    # List cataloged models or inspect exact download sizes before pulling:
    ./setup_ai.pl --config ai_config.yaml --list
    ./setup_ai.pl --config ai_config.yaml --tiers sweetspot,encoders --dry-run-size

    # Weights-only archival download (requires only perl, YAML::Tiny, and curl):
    ./setup_ai.pl --config ai_config.yaml \
        --models-dir /mnt/storage/ai-models \
        --skip-build --skip-python --parallel 4

    # Full engine build (NVMe) + parallel weight download (bulk storage):
    ./setup_ai.pl --config ai_config.yaml \
        --dir ~/local-ai --models-dir /mnt/storage/ai-models \
        --jobs 8 --parallel 4

    # Resume safely after network interruption without rebuilding engines/venv:
    ./setup_ai.pl --config ai_config.yaml \
        --dir ~/local-ai --models-dir /mnt/storage/ai-models \
        --resume --parallel 4

    # Finish environment setup and generate run_model.pl after fixing build/Python:
    ./setup_ai.pl --config ai_config.yaml \
        --dir ~/local-ai --models-dir /mnt/storage/ai-models \
        --resume --skip-models

    # Deep on-disk SHA256 integrity audit bypassing .verified_hashes.json:
    ./setup_ai.pl --config ai_config.yaml \
        --models-dir /mnt/storage/ai-models --verify-only

    # Windows (Strawberry Perl + built-in curl.exe):
    perl setup_ai.pl --config ai_config.yaml --skip-build --skip-python

=head1 REQUIRED ARGUMENTS

None. All parameters have defaults (reading C<ai_config.yaml> in the current
working directory and installing under C<~/local-ai> or
C<%USERPROFILE%\local-ai>).

=head1 OPTIONS

=head2 Configuration and Path Options

=over 4

=item C<--config FILE>

Path to the YAML configuration file defining C<defaults>, C<infra>, C<python>,
and C<models> (default: C<ai_config.yaml>).

=item C<--dir PATH>

Root installation directory for cloned C/C++ repositories, compiled binaries,
the Python C<venv>, C<.installed_catalog.json>, and C<run_model.pl> (default:
C<~/local-ai> on POSIX, C<%USERPROFILE%\local-ai> on Windows).

=item C<--models-dir PATH>

Storage directory for downloaded model weights (default: C<< <--dir>/models >>).
Protected during active downloads by an exclusive non-blocking lockfile
(C<< <--models-dir>/.setup_ai.lock >>).

=back

=head2 Model Selection Options

=over 4

=item C<--tiers LIST>

Comma-separated list of model tiers from C<ai_config.yaml> to list, measure,
verify, or download (default: C<all>; e.g.,
C<sweetspot,fast,moe,encoders,rag>).

=item C<--models LIST>

Comma-separated list of specific model IDs to process (e.g.,
C<qwen3-14b,flux1-schnell,bge-m3>). When non-empty, B<overrides C<--tiers>>.

=back

=head2 Inspection and Auditing Options

=over 4

=item C<--list>

Print a formatted table (C<ID>, C<TIER>, C<KIND>, C<SOURCE>) of all selected
models and exit with status C<0> without building or downloading.

=item C<--dry-run-size>

Query exact file counts and byte totals via the Hugging Face tree API and HTTP
C<HEAD> requests for all selected models, print per-model and grand-total
sizes in GB/TB, and exit with status C<0>.

=item C<--verify-only>

Perform an uncached full-disk SHA256 and size audit of already-downloaded
C<hf_gguf>, C<sd_flux> (including auxiliary C<vae>, C<clip_l>, and C<t5xxl>
weights), C<sd_single>, and C<hf_snapshot> files against Hugging Face
C<lfs.oid> digests (bypassing C<.verified_hashes.json>). Reports C<PASS>,
C<FAIL>, C<MISSING>, or C<NO_HASH>, and exits with status C<1> if any file is
C<FAIL> or C<MISSING>.

=back

=head2 Build, Download, and Resilience Options

=over 4

=item C<--jobs N>

Parallel compilation threads passed to C<cmake --build ... -j N> (default:
auto-detected CPU cores via C<NUMBER_OF_PROCESSORS>, C<nproc>, C<getconf>, or
C<sysctl>, falling back to C<4>; clamped to C<< >= 1 >>).

=item C<--parallel N>

Number of concurrent forked worker processes for C<curl> downloads and SHA256
verification on POSIX platforms (default: C<1>; clamped to C<< >= 1 >>; runs
serially on platforms without native POSIX C<fork> such as C<MSWin32>).

=item C<--progress> / C<--no-progress>

Enable or disable the live multi-line ANSI progress dashboard on POSIX TTYs
and C<curl --progress-bar> on interactive non-fork terminals (default: enabled
automatically when C<STDOUT> is an ANSI-capable terminal).

=item C<--retries N>

Maximum inline retry attempts with exponential backoff (5s, 10s, 20s, 40s,
capped at 60s) per API request, C<git>/C<pip> step, or file download (default:
C<5>; clamped to C<< >= 1 >>).

=item C<--retry-passes N>

Number of automatic end-of-batch retry passes for any files or API resolutions
that failed during the main pass, executed at most 2 workers wide (default:
C<2>; clamped to C<< >= 0 >>; set C<0> to disable).

=item C<--retry-wait SEC>

Cooldown pause in seconds before starting each end-of-batch retry pass
(default: C<30>; clamped to C<< >= 0 >>).

=item C<--timeout SEC>

Stall/transfer timeout in seconds passed to C<curl --speed-time> (with 1024
B/s floor) during weight downloads and C<curl --max-time> during API queries
(default: C<120>; clamped to C<< >= 10 >>).

=item C<--fail-fast>

Abort immediately on the first failed environment stage (Stage 1 C/C++ build
or Stage 2 Python C<venv>) or first failed model/file instead of treating
Stage 1/2 as non-fatal and continuing through end-of-batch retry passes.

=item C<--verify> / C<--no-verify>

Enable or disable cryptographic SHA256 verification against Hugging Face
C<lfs.oid> digests during downloads (default: C<--verify> enabled). Verified
files record their C<(size, mtime, ctime, ino, sha256)> signature in
C<< <--models-dir>/.verified_hashes.json >> so subsequent runs fast-skip
unchanged files (C<SKIP cached-sha256>).

=back

=head2 Recovery and Stage-Skipping Options

=over 4

=item C<--resume>

Safe recovery mode: skips already-built C/C++ engines (C<.build_ok> or target
binaries) and an already-provisioned Python C<venv> (C<.venv_ok>), fast-skips
files matching C<.verified_hashes.json>, resumes partial C<.part> downloads via
HTTP Range, and generates/updates C<run_model.pl> once environment stages
succeed.

=item C<--skip-build>

Skip Stage 1 (cloning/updating and compiling C/C++ C<infra> repositories)
without probing or warning about missing C<git>, C<cmake>, or C<nvcc>.

=item C<--skip-python>

Skip Stage 2 (creating/updating C<< <--dir>/venv >> and installing Python
packages) without probing or warning about missing Python 3; C<hf_snapshot>
repositories still download via C<curl>.

=item C<--skip-models>

Skip Stage 3 (weight resolution and downloading). Preserves an existing
C<run_model.pl>, or generates it from C<.installed_catalog.json> when paired
with C<--resume> after resolving an earlier Stage 1/2 failure.

=item C<-h>, C<--help>

Display built-in CLI help and workflow examples, then exit with status C<0>.

=back

=head1 DESCRIPTION

C<setup_ai.pl> is the cross-OS build, archival, verification, and launcher
generation engine of B<SaveTheModels>. Driven entirely by F<ai_config.yaml>,
it executes five coordinated stages:

=over 4

=item 1. B<C/C++ Inference Engines (Stage 1, non-fatal by default):> Clones or updates C<llama.cpp>, C<whisper.cpp>, and C<stable-diffusion.cpp> (supporting pinned C<rev> tags/SHAs and submodules) and compiles Release targets via CMake across single-config and multi-config generators.

=item 2. B<Python Virtual Environment (Stage 2, non-fatal by default):> Creates C<< <--dir>/venv >> and installs configured PyTorch wheels (C<index_url>, C<torch_pkgs>) and C<extra_pkgs> via C<python -m pip>.

=item 3. B<Resumable Parallel Weight Archival & SHA256 Verification (Stage 3):> Resolves C<hf_gguf>, C<sd_flux>, C<sd_single>, C<whisper>, and C<hf_snapshot> entries directly against Hugging Face HTTPS endpoints, stages downloads to C<< <file>.part >> across a signal-safe worker pool, verifies exact byte length and C<lfs.oid> SHA256 checksums (with automatic clean re-download on mismatch), atomically promotes verified files, and runs end-of-batch retry passes.

=item 4. B<Catalog Persistence & Launcher Generation (Stage 4):> Merges verified installations into C<< <--dir>/.installed_catalog.json >> (pruning deleted weights) and atomically writes C<< <--dir>/run_model.pl >> when environment stages succeeded and a local runtime is present.

=item 5. B<Recovery Diagnostics (Stage 5):> If any environment stage or model failed, preserves all completed work and prints an exact C<--resume> command before exiting with status C<1>.

=back

=head1 DIAGNOSTICS

=over 4

=item Exit status C<0>

All requested stages (or read-only C<--help>, C<--list>, C<--dry-run-size>, or
clean C<--verify-only>) succeeded.

=item Exit status C<1>

One or more environment stages or model downloads failed, C<--verify-only>
detected C<FAIL> or C<MISSING> files, or a fatal configuration/lock/filesystem
check aborted execution. Follow the printed C<--resume> remediation command.

=item Exit status C<2>

Invalid CLI option syntax was supplied to C<GetOptions> (usage printed to
C<STDERR>).

=item Exit status C<130> / C<143>

Interrupted by C<SIGINT> (C<Ctrl-C>, exit C<130>) or
C<SIGTERM>/C<SIGHUP>/C<SIGBREAK> (exit C<143>). All active workers and C<curl>
children (both POSIX process groups and asynchronous Windows C<P_NOWAIT>
spawns) are terminated cleanly, C<.verified_hashes.json> is flushed
atomically, and C<.part> files are preserved for C<--resume>.

=item C<ERROR: Another setup_ai.pl instance (PID ...) is already writing to '...'.>

C<< <--models-dir>/.setup_ai.lock >> is held by an active process. Wait for it
to finish or stop it before starting another download run.

=item C<!!  [WARN] Skipping C/C++ engine builds (...)> / C<Skipping Python venv provisioning (...)>

Optional build or Python prerequisites were absent. Stage 3 weight downloads
still proceed (unless C<--fail-fast> is set), C<run_model.pl> is withheld, and
the process exits C<1> after saving weights; pass C<--skip-build --skip-python>
for an intentional exit-C<0> weights-only run.

=back

=head1 CONFIGURATION AND ENVIRONMENT

=over 4

=item F<ai_config.yaml>

Defines C<defaults> (C<quant_regex>, C<exclude_regex>), C<infra> C/C++ build
 specifications, C<python> virtual environment packages, and C<models> catalog
entries.

=item F<< <--models-dir>/.setup_ai.lock >>

Mode-C<0600> advisory lockfile preventing concurrent writers in the same
models directory.

=item F<< <--models-dir>/.verified_hashes.json >>

Atomic JSON cache mapping verified local file paths to C<(size, mtime, ctime,
ino, sha256)>, flushed every ~30 seconds, on batch completion, and on signal
interruption. Delete this file (or run C<--verify-only>) to force a full
on-disk re-hash.

=item F<< <--dir>/.installed_catalog.json >>, F<.build_ok>, F<.venv_ok>

Incremental catalog state for C<run_model.pl> regeneration and stage completion
stamps honored by C<--resume>.

=item Environment Variables

C<HF_TOKEN> (optional Hugging Face Bearer token passed via mode-C<0600>
C<curl -K> tempfiles strictly to C<https://huggingface.co>),
C<NUMBER_OF_PROCESSORS> (Windows CPU core count), C<COLUMNS> (terminal width),
and C<HOME> / C<USERPROFILE> / C<HOMEDRIVE> / C<HOMEPATH>. Generated
C<run_model.pl> additionally honors C<HOST> (default C<127.0.0.1>), C<PORT>
(default C<8080>), C<CUDA_VISIBLE_DEVICES>, C<GGML_VK_VISIBLE_DEVICES>, and
C<HIP_VISIBLE_DEVICES>.

=back

=head1 DEPENDENCIES

=over 4

=item * B<Required for all modes (weights archival, verification, discovery):> Perl 5 core modules (C<Config>, C<Cwd>, C<Digest::SHA>, C<Errno>, C<Fcntl>, C<File::Basename>, C<File::Find>, C<File::Path>, C<File::Spec>, C<File::Temp>, C<Getopt::Long>, C<IO::Select>, C<JSON::PP>, C<POSIX>, C<Text::ParseWords>, C<Time::HiRes>), CPAN module C<YAML::Tiny>, and external C<curl>.

=item * B<Optional Windows Perl modules:> C<Win32API::File> (native C<MoveFileEx> atomic replacement, with pure-Perl backup-swap fallback) and C<Win32::Console::ANSI> (legacy console VT support).

=item * B<Optional local build & runtime tools (Stage 1 / Stage 2 / C<run_model.pl>):> C<git>, C<cmake>, a C/C++ compiler toolchain, GPU SDKs (CUDA C<nvcc>, Vulkan SDK, Xcode Metal, or ROCm), C<python3> with C<venv>, and C<espeak-ng> (for Kokoro TTS).

=back

=head1 INCOMPATIBILITIES

=over 4

=item * Native Windows (C<MSWin32>) lacks true POSIX C<fork()>; C<--parallel> automatically runs serially on Windows while preserving resumable C<curl> downloads and SHA256 verification.

=item * Windows C<.bat> and C<.cmd> tool wrappers are ignored by design so C<cmd.exe> never parses C<&> or C<%> in URLs or model flags.

=item * Symbolic links at lockfiles, ledgers, C<run_model.pl>, or inside model directories are refused to prevent symlink-traversal overwrites.

=back

=head1 BUGS AND LIMITATIONS

=over 4

=item * C<--verify-only> audits C<hf_gguf>, C<sd_flux> (including auxiliary weights), C<sd_single>, and C<hf_snapshot> entries; C<whisper> GGML files are SHA256-verified during download under C<--verify> rather than in C<--verify-only>.

=item * Advisory file locking via C<flock()> on network filesystems (NFSv3/SMB) depends on mount lock-daemon support; avoid pointing multiple hosts at the same C<--models-dir> simultaneously.

=back

=head1 AUTHOR

Christos Argyropoulos

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy of
the License at C<http://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.

=cut

