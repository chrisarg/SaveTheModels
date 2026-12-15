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
use Digest::SHA    ();
use Fcntl          qw(:flock);
use File::Basename qw(dirname basename);
use File::Path     qw(make_path);
use File::Spec;
use Getopt::Long qw(GetOptions);
use IO::Select;
use JSON::PP    qw(decode_json encode_json);
use POSIX       qw(:sys_wait_h _exit);
use Time::HiRes qw(time sleep);
use YAML::Tiny;

my $IS_WIN    = ( $^O eq 'MSWin32' )            ? 1 : 0;
my $CAN_FORK  = ( !$IS_WIN && $Config{d_fork} ) ? 1 : 0;
my $EXE       = $Config{_exe} // '';
my @STAT_KEYS = qw(size mtime ctime ino);

sub home_dir {
    return
         $ENV{HOME}
      || $ENV{USERPROFILE}
      || (
        $ENV{HOMEDRIVE} && $ENV{HOMEPATH}
        ? "$ENV{HOMEDRIVE}$ENV{HOMEPATH}"
        : '.'
      );
}

sub is_exe {
    my ($p) = @_;
    return defined($p) && -f $p && ( $IS_WIN || -x _ ) ? 1 : 0;
}

sub ansi_ok {
    return 0 unless -t STDOUT;
    return 1 unless $IS_WIN;
    return 1
      if $ENV{WT_SESSION}
      || $ENV{TERM_PROGRAM}
      || $ENV{ANSICON}
      || $ENV{TERM};
    return eval { require Win32::Console::ANSI; 1 } ? 1 : 0;
}

sub has_tool {
    my ($name) = @_;
    return undef unless defined $name && length $name;
    my @exts =
      $IS_WIN
      ? ( '', split /;/, ( $ENV{PATHEXT} || '.COM;.EXE;.BAT;.CMD' ) )
      : ('');
    my @bases =
        ( File::Spec->file_name_is_absolute($name) || $name =~ m{[\\/]} )
      ? ($name)
      : map { File::Spec->catfile( $_, $name ) }
      grep { defined && length } File::Spec->path();
    for my $b (@bases) {
        for my $ext (@exts) {
            return "$b$ext" if is_exe("$b$ext");
        }
    }
    return undef;
}

sub capture_cmd {
    my ( $hide_err, @cmd ) = @_;
    return undef unless has_tool( $cmd[0] );
    my $saved_err;
    if ($hide_err) {
        open $saved_err, '>&', \*STDERR;
        open STDERR,     '>',  File::Spec->devnull();
    }
    my ( $out, $ok, $rc ) = ( undef, 0, -1 );
    if ( open my $fh, '-|', @cmd ) {
        local $/;
        $out = <$fh>;
        $ok  = close($fh);
        $rc  = $?;
    }
    if ($saved_err) {
        open STDERR, '>&', $saved_err;
        close $saved_err;
    }
    $? = $rc;
    return $ok ? $out : undef;
}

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

# ==============================================================================
# CLI OPTIONS
# ==============================================================================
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
  --verify-only       Audit already-downloaded hf_gguf, sd_flux, and hf_snapshot
                      files against Hugging Face lfs.oid SHA256 hashes and sizes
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

$parallel     = 1  if $parallel < 1;
$jobs         = 1  if $jobs < 1;
$retries      = 1  if $retries < 1;
$retry_passes = 0  if $retry_passes < 0;
$retry_wait   = 0  if $retry_wait < 0;
$timeout      = 10 if $timeout < 10;

my $yaml = YAML::Tiny->read($config_file)
  or die "ERROR: Cannot read '$config_file': " . YAML::Tiny->errstr . "\n";
my $cfg = $yaml->[0];

my $defaults = $cfg->{defaults} || {};
my @INFRA    = @{ $cfg->{infra}  || [] };
my @MODELS   = @{ $cfg->{models} || [] };
my $py_cfg   = $cfg->{python} || {};

$base_dir   = File::Spec->canonpath($base_dir);
$models_dir = File::Spec->canonpath( $models_dir
      || File::Spec->catdir( $base_dir, 'models' ) );
my $venv_dir = File::Spec->catdir( $base_dir, 'venv' );
my $models_lock_fh;

my %want_tier  = map { $_ => 1 } split /,/, $tiers_opt;
my %want_model = map { $_ => 1 } grep { length } split /,/, $models_opt;

sub is_selected {
    my ($m) = @_;
    return %want_model
      ? $want_model{ $m->{id} }
      : ( $want_tier{all} || $want_tier{ $m->{tier} } );
}

if ($list_only) {
    printf "%-22s %-11s %-12s %s\n", "ID",     "TIER",   "KIND",   "SOURCE";
    printf "%-22s %-11s %-12s %s\n", "-" x 22, "-" x 11, "-" x 12, "-" x 45;
    for my $m ( grep { is_selected($_) } @MODELS ) {
        printf "%-22s %-11s %-12s %s\n", $m->{id}, $m->{tier}, $m->{kind},
          ( $m->{repo} // $m->{model_url} // $m->{model} );
    }
    exit 0;
}

# ==============================================================================
# HELPERS & PROGRESS FORMATTING
# ==============================================================================
sub file_size {
    my ($p) = @_;
    return ( defined($p) && -f $p ) ? ( -s _ // 0 ) : undef;
}

sub rel_to_local {
    my ( $base, $rel ) = @_;
    return File::Spec->catfile( $base, grep { length } split m{[\\/]}, $rel );
}

sub perl_sq {
    my ($s) = @_;
    $s //= '';
    $s =~ s/([\\'])/\\$1/g;
    return "'$s'";
}

sub atomic_replace {
    my ( $src, $dst ) = @_;
    return 1 if rename( $src, $dst );
    if ( $IS_WIN && -e $dst ) {
        chmod 0666, $dst;
        unlink $dst;
        return 1 if rename( $src, $dst );
    }
    return 0;
}

sub retry_delay {
    my $d = 5 * ( 2**( $_[0] - 1 ) );
    return $d > 60 ? 60 : $d;
}

sub uri_escape_path {
    my ($p) = @_;
    $p =~ s{([^A-Za-z0-9._~/-])}{sprintf('%%%02X', ord($1))}ge;
    return $p;
}

sub write_stamp {
    open my $fh, '>', $_[0] or return;
    print $fh scalar(localtime) . "\n";
    close $fh;
}

sub acquire_models_lock {
    my ($dir) = @_;
    my $lock_path = File::Spec->catfile( $dir, '.setup_ai.lock' );
    open my $fh, '+>>', $lock_path
      or die "ERROR: Cannot open lockfile '$lock_path': $!\n";
    my $locked = eval { flock( $fh, LOCK_EX | LOCK_NB ) };
    if ( !$@ && !$locked ) {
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
    truncate( $fh, 0 );
    seek( $fh, 0, 0 );
    print $fh "$$\n";
    select( ( select($fh), $| = 1 )[0] );
    return $fh;
}

sub term_cols {
    my $c = $ENV{COLUMNS} || 0;
    if ( !$c && !$IS_WIN ) {
        my $t = capture_cmd( 1, 'tput', 'cols' );
        $c = $1 if defined $t && $t =~ /(\d+)/;
    }
    return ( !$c || $c < 50 ) ? 100 : $c;
}

sub fit_line {
    my ( $line, $max_cols ) = @_;
    my $limit = $max_cols - 1;
    return length($line) <= $limit
      ? $line
      : substr( $line, 0, $limit - 1 ) . '~';
}

sub short_name {
    my ( $name, $max ) = @_;
    return $name                    if length($name) <= $max;
    return substr( $name, 0, $max ) if $max < 7;
    my $head = int( ( $max - 3 ) / 2 );
    return
        substr( $name, 0, $head ) . '...'
      . substr( $name, -( $max - 3 - $head ) );
}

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

sub fmt_rate {
    my ($bps) = @_;
    return '  -- MB/s' if !$bps || $bps <= 0;
    return $bps >= 1024**2
      ? sprintf( '%5.1f MB/s', $bps / ( 1024**2 ) )
      : sprintf( '%5.1f KB/s', $bps / 1024 );
}

sub fmt_eta {
    my ($sec) = @_;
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

sub run_cmd {
    my (@cmd) = @_;
    print "==> Running: @cmd\n";
    system(@cmd) == 0
      or die "ERROR: Command failed (exit " . ( $? >> 8 ) . "): @cmd\n";
}

sub run_cmd_retry {
    my ( $label, @cmd ) = @_;
    for my $attempt ( 1 .. $retries ) {
        print "==> [$label attempt $attempt/$retries] @cmd\n";
        my $rc = system(@cmd);
        return 1 if $rc == 0;
        my $code = $rc >> 8;
        die "$label failed after $retries attempts (last exit $code)\n"
          if $attempt >= $retries;
        my $delay = retry_delay($attempt);
        warn "!!  $label failed (exit $code); retrying in ${delay}s...\n";
        sleep $delay;
    }
}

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

sub resolve_engine_bin {
    return find_sub_exe( $_[0],
        [ ['bin'], [ 'bin', 'Release' ], ['Release'], [] ], $_[1] );
}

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

sub venv_exe {
    return find_sub_exe( $venv_dir,
        [ $IS_WIN ? ( ['Scripts'], ['bin'] ) : ( ['bin'], ['Scripts'] ) ],
        $_[0] );
}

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

sub is_venv_ready {
    return 0 unless is_exe( venv_exe('python') );
    return 1 if -f File::Spec->catfile( $venv_dir, '.venv_ok' );
    return ( grep { is_exe( venv_exe($_) ) } qw(hf huggingface-cli) ) ? 1 : 0;
}

sub check_prereqs {
    my ($failed_env_ref) = @_;
    if ( !$skip_models ) {
        has_tool('curl')
          or die "ERROR: Required tool 'curl' not found in PATH.\n";
    }

    my ( $can_build, $can_python ) = ( 1, 1 );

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

sub hf_auth_args {
    return $ENV{HF_TOKEN}
      ? ( '-H', "Authorization: Bearer $ENV{HF_TOKEN}" )
      : ();
}

sub hf_list_files_recursive {
    my ($repo) = @_;
    my $url =
      "https://huggingface.co/api/models/$repo/tree/main?recursive=true";
    my $last_err = '';

    for my $attempt ( 1 .. $retries ) {
        my $json = capture_cmd(
            0,    'curl',       '-fsSL',  '--connect-timeout',
            '30', '--max-time', $timeout, hf_auth_args(),
            $url
        );
        if ( defined $json && length $json ) {
            my $parsed = eval { decode_json($json) };
            if ( !$@ && ref($parsed) eq 'ARRAY' ) {
                return map {
                    my $lfs = ref( $_->{lfs} ) eq 'HASH' ? $_->{lfs} : {};
                    {
                        path   => $_->{path},
                        size   => $lfs->{size} // $_->{size} // 0,
                        sha256 => lc( $lfs->{oid} // '' ),
                    }
                } grep { ( $_->{type} // '' ) eq 'file' } @$parsed;
            }
            $last_err = $@ || 'unexpected JSON response';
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

sub remote_url_size {
    my ($url) = @_;
    for my $attempt ( 1 .. 3 ) {
        my $hdr = capture_cmd(
            0,    'curl',       '-fsSIL', '--connect-timeout',
            '20', '--max-time', '60',     hf_auth_args(),
            $url
        );
        if ( defined $hdr ) {
            my $size;
            $size = $1 while $hdr =~ /^content-length:\s*(\d+)/igm;
            return $size + 0 if defined $size;
        }
        sleep( 2 * $attempt ) if $attempt < 3;
    }
    return undef;
}

sub file_sha256 {
    my ($path) = @_;
    return '' unless -f $path;
    my $sha = Digest::SHA->new(256);
    $sha->addfile( $path, 'b' );
    return lc( $sha->hexdigest );
}

# Runs curl without internal --retry (Perl controls retries cleanly) and, on
# POSIX workers, watches parent PID so curl cannot survive as an orphan.
sub run_curl {
    my ( $url, $dest, $resume_dl, $quiet, $parent_pid ) = @_;
    my @mode =
        $quiet                                   ? ('-fsL')
      : ( !$CAN_FORK && $progress && -t STDOUT ) ? ( '-fL', '--progress-bar' )
      :                                            ('-fsSL');
    my @cmd = (
        'curl', @mode, '--connect-timeout', '30', '--speed-time', $timeout,
        '--speed-limit', '1024',
    );
    my $cur_sz = file_size($dest);
    push @cmd, ( '-C', '-' ) if $resume_dl && defined($cur_sz) && $cur_sz > 0;
    push @cmd, ( hf_auth_args(), '-o', $dest, $url );

    return system(@cmd) unless $parent_pid && $CAN_FORK;

    my $cpid = fork();
    return -1 unless defined $cpid;
    exec(@cmd) or _exit(127) if $cpid == 0;

    while (1) {
        my $res = waitpid( $cpid, WNOHANG );
        return $? if $res == $cpid;
        return -1 if $res < 0;
        if ( getppid() != $parent_pid ) {
            kill 'TERM', $cpid;
            sleep 0.25;
            kill 'KILL', $cpid if waitpid( $cpid, WNOHANG ) == 0;
            _exit(143);
        }
        sleep 0.25;
    }
}

# Downloads into <dest>.part, verifies exact size and SHA256, and atomically
# renames to <dest> unless stat+expected SHA256 already match the local ledger.
sub download_and_verify {
    my ( $item, $emit, $parent_pid, $verified_ref ) = @_;
    my ( $url, $dest, $expected, $size ) = @{$item}{qw(url dest sha256 size)};
    my $part  = "$dest.part";
    my $name  = basename($dest);
    my $quiet = defined $emit ? 1 : 0;
    $verified_ref ||= {};

    my $say_phase = sub { $emit->("PHASE $_[0]") if $emit; };
    my $say_warn  = sub { $emit ? $emit->("WARN $_[0]") : warn "!!  $_[0]\n"; };
    my $record_verified = sub {
        return unless $verify && $expected;
        my $post_st = file_stat_sig($dest) or return;
        my $sha     = lc($expected);
        if ($emit) {
            $emit->(
                join( ' ', 'VERIFIED', @{$post_st}{@STAT_KEYS}, $sha, $dest ) );
        }
        else {
            $verified_ref->{$dest} =
              { sha256 => $sha, map { $_ => $post_st->{$_} + 0 } @STAT_KEYS };
        }
    };
    my $skip_ok = sub {
        my ( $reason, $do_record ) = @_;
        unlink $part         if -f $part;
        $record_verified->() if $do_record;
        $emit ? $emit->("SKIP $reason") : print "==> [SKIP $reason] $name\n";
        return 0;
    };

    # 1. Check existing final file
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
            return $skip_ok->( 'valid', 1 )
              if ( !defined($size) || $local_sz == $size )
              && file_sha256($dest) eq lc($expected);
        }
        else {
            my $remote_sz = defined($size) ? $size : remote_url_size($url);
            return $skip_ok->('size-match')
              if defined($remote_sz) && $local_sz == $remote_sz;
        }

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

    # 2. Download to .part and verify (round 1: resume, round 2: clean)
    for my $round ( 1 .. 2 ) {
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

            $rc = run_curl( $url, $part, $use_resume, $quiet, $parent_pid );
            last if $rc == 0;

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
                sleep $delay;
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
            my $actual = file_sha256($part);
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

# Returns list of failed queue items (does not die unless --fail-fast).
sub download_batch {
    my ( $queue_ref, $max_workers, $label ) = @_;
    my @queue = @$queue_ref;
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

    # Serial / non-forking path
    if ( !$CAN_FORK || ( !$use_dashboard && $max_workers <= 1 ) ) {
        my $serial_sig = sub {
            my $sig_name = $_[0] || 'INT';
            my $saved    = ( $ledger_dirty && $ledger_file ) ? 1 : 0;
            $flush_ledger->();
            warn "\n!!  Caught SIG$sig_name; "
              . ( $saved ? "saved verified hash cache and " : "" )
              . "preserved .part files for --resume.\n";
            exit( $sig_name eq 'INT' ? 130 : 143 );
        };
        local @SIG{@trap_sigs} = ($serial_sig) x scalar(@trap_sigs);

        for my $item (@queue) {
            make_path( dirname( $item->{dest} ) );
            my $prev_rec = $verified_ledger{ $item->{dest} };
            my $rc =
              download_and_verify( $item, undef, undef, \%verified_ledger );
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

    my $total_files = scalar(@queue);
    my $total_bytes = 0;
    $total_bytes += ( $_->{size} || 0 ) for @queue;
    my ( $done_files, $done_bytes, $fail_count ) = ( 0, 0, 0 );

    print "==> [$label] Starting $total_files file(s) ("
      . fmt_size($total_bytes)
      . ") with $max_workers worker(s)\n";

    my ( %active, %pipe_owner );
    my @free_slots = ( 1 .. $max_workers );
    my $sel        = IO::Select->new();
    my $cols       = $use_dashboard ? term_cols() : 100;
    my $drawn      = 0;
    my $parent_pid = $$;

    local $| = 1;
    local $SIG{WINCH} = sub { $cols = term_cols(); }
      if $use_dashboard && exists $SIG{WINCH};

    my $cur_dl_bytes =
      sub { file_size("$_[0].part") // file_size( $_[0] ) // 0 };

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
                my $msg = $1;
                if    ( $msg =~ /^PHASE\s+(.+)$/ ) { $w->{phase}   = $1; }
                elsif ( $msg =~ /^SKIP\s+(.+)$/ )  { $w->{skipped} = $1; }
                elsif ( $msg =~
/^VERIFIED\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+([0-9a-fA-F]{64})\s+(.+)$/
                  )
                {
                    $verified_ledger{$6} = {
                        size   => $1 + 0,
                        mtime  => $2 + 0,
                        ctime  => $3 + 0,
                        ino    => $4 + 0,
                        sha256 => lc($5),
                    };
                    $ledger_dirty = 1;
                }
                elsif ( $msg =~ /^WARN\s+(.+)$/ ) {
                    $log_line->( "!!  $1", 1 );
                }
            }
            last unless $all;
        }
    };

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

    my $kill_all_workers = sub {
        my $sig_name = $_[0] || 'INT';
        $clear_dash->();
        for my $pid ( keys %active ) {
            kill 'TERM', -$pid, $pid;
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
    local @SIG{@trap_sigs} = ($kill_all_workers) x scalar(@trap_sigs);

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

    my ( $idx, $last_render ) = ( 0, 0 );
    while ( $idx < @queue || %active ) {
        while ( $idx < @queue
            && scalar( keys %active ) < $max_workers
            && !( $fail_fast && @failed ) )
        {
            my $item = $queue[ $idx++ ];
            make_path( dirname( $item->{dest} ) );

            pipe( my $rfh, my $wfh ) or die "ERROR: pipe() failed: $!\n";
            my $pid = fork();
            die "ERROR: fork() failed: $!\n" unless defined $pid;

            if ( $pid == 0 ) {
                eval { POSIX::setpgid( 0, 0 ) };
                @SIG{@trap_sigs} = ('DEFAULT') x scalar(@trap_sigs);
                close $rfh;
                close $models_lock_fh if $models_lock_fh;
                for my $other ( values %active ) {
                    close $other->{pipe} if $other->{pipe};
                }
                select( ( select($wfh), $| = 1 )[0] );
                my $rc =
                  download_and_verify( $item, sub { print $wfh "$_[0]\n"; },
                    $parent_pid, \%verified_ledger );
                close $wfh;
                _exit($rc);
            }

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
                    $slot, $item->{model_id}, basename( $item->{dest} )
                ),
                0
            ) unless $use_dashboard;
        }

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

sub filter_ggufs {
    my ( $entries_ref, $m ) = @_;
    my $q_re  = $m->{quant_regex} // $defaults->{quant_regex} // '(?i)\.gguf$';
    my $ex_re = $m->{exclude_regex} // $defaults->{exclude_regex} // '';
    my @matched =
      grep { $_->{path} =~ /$q_re/ && $_->{path} !~ /mmproj/i } @$entries_ref;
    @matched = grep { $_->{path} !~ /$ex_re/ } @matched if length $ex_re;
    return @matched;
}

sub whisper_hf_spec {
    my ($m) = @_;
    my $repo =
      ( $m->{model} =~ /tdrz/ )
      ? 'akashmjn/tinydiarize-whisper.cpp'
      : 'ggerganov/whisper.cpp';
    return ( $repo, "ggml-$m->{model}.bin" );
}

sub hf_repo_files {
    my ($m) = @_;
    my @all = hf_list_files_recursive( $m->{repo} );
    return ( \@all, [] ) if $m->{kind} eq 'hf_snapshot';
    my @ggufs = filter_ggufs( \@all, $m );
    my @mm =
      $m->{mmproj} ? ( grep { $_->{path} =~ /$m->{mmproj}/ } @all ) : ();
    return ( \@ggufs, \@mm );
}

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

sub queue_gguf_files {
    my ( $id, $m, $m_dir, $ggufs_ref, $queue_ref ) = @_;
    my ( $default_file, $def_re ) = ( '', $m->{default_quant} || '' );
    for my $f (@$ggufs_ref) {
        my $item = hf_queue_item( $id, $m->{repo}, $m_dir, $f );
        push @$queue_ref, $item;
        $default_file = $item->{dest}
          if !$default_file && $def_re && $f->{path} =~ /$def_re/;
    }
    return $default_file || rel_to_local( $m_dir, $ggufs_ref->[0]{path} );
}

sub resolve_model {
    my ( $m, $queue_ref, $installed_ref ) = @_;
    my $id    = $m->{id};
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
            warn "WARN: No GGUFs matched in $m->{repo}; skipping.\n";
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
        my %aux;
        for my $spec (
            [ vae    => 'ae.safetensors',     $m->{vae_url} ],
            [ clip_l => 'clip_l.safetensors', $m->{clip_l_url} ],
            [ t5xxl  => 't5xxl-Q4_K_M.gguf',  $m->{t5xxl_url} ],
          )
        {
            my ( $key, $fname, $url ) = @$spec;
            $aux{$key} = File::Spec->catfile( $m_dir, $fname );
            push @$queue_ref,
              {
                model_id => $id,
                url      => $url,
                dest     => $aux{$key},
                size     => remote_url_size($url),
                sha256   => '',
              };
        }
        $installed_ref->{$id} = {
            type    => 'sd_flux',
            dir     => $m_dir,
            default => $default_unet,
            %aux,
            flags => $m->{flags},
        };
    }
    elsif ( $m->{kind} eq 'sd_single' ) {
        my $dest = File::Spec->catfile( $m_dir, $m->{filename} );
        push @$queue_ref,
          {
            model_id => $id,
            url      => $m->{model_url},
            dest     => $dest,
            size     => remote_url_size( $m->{model_url} ),
            sha256   => '',
          };
        $installed_ref->{$id} =
          { type => 'sd_single', default => $dest, flags => $m->{flags} };
    }
    elsif ( $m->{kind} eq 'hf_snapshot' ) {
        my ($all) = hf_repo_files($m);
        if ( !@$all ) {
            warn
              "WARN: No files found in snapshot repo $m->{repo}; skipping.\n";
            return;
        }
        push @$queue_ref,
          map { hf_queue_item( $id, $m->{repo}, $m_dir, $_ ) } @$all;
        $installed_ref->{$id} =
          { type => 'python', default => $m_dir, tier => $m->{tier} };
    }
}

sub file_stat_sig {
    my ($path) = @_;
    my @st = stat($path) or return undef;
    return {
        size  => ( $st[7]  // 0 ) + 0,
        mtime => ( $st[9]  // 0 ) + 0,
        ctime => ( $st[10] // 0 ) + 0,
        ino   => ( $st[1]  // 0 ) + 0,
    };
}

sub load_verified_ledger {
    my ($path) = @_;
    return {} unless defined $path && -f $path;
    open my $fh, '<', $path or return {};
    local $/;
    my $data = eval { decode_json( scalar <$fh> ) };
    close $fh;
    return ( ref($data) eq 'HASH' ) ? $data : {};
}

sub save_verified_ledger {
    my ( $path, $ledger_ref ) = @_;
    return unless defined $path && length $path;
    my $tmp = sprintf( '%s.tmp.%d.%d', $path, $$, int( time() * 1_000_000 ) );
    open my $fh, '>', $tmp or do {
        warn "WARN: Cannot write '$tmp': $!\n";
        return;
    };
    print $fh encode_json($ledger_ref);
    if ( !close($fh) || !atomic_replace( $tmp, $path ) ) {
        warn "WARN: Cannot finalize '$path': $!\n";
        unlink $tmp;
    }
}

# ==============================================================================
# VERIFY-ONLY MODE (Audit local HF files against lfs.oid SHA256 & sizes)
# ==============================================================================
if ($verify_only) {
    has_tool('curl') or die "ERROR: 'curl' is required for --verify-only.\n";
    my %counts = ( PASS => 0, FAIL => 0, MISSING => 0, NO_HASH => 0 );

    printf "%-8s  %-22s  %s\n", "STATUS", "MODEL",  "FILE";
    printf "%-8s  %-22s  %s\n", "-" x 8,  "-" x 22, "-" x 55;

    for my $m ( grep { is_selected($_) } @MODELS ) {
        next unless $m->{kind} =~ /^(?:hf_gguf|sd_flux|hf_snapshot)$/;
        my $m_dir = File::Spec->catdir( $models_dir, $m->{id} );
        my ( $pri, $mm ) = hf_repo_files($m);
        for my $f ( @$pri, @$mm ) {
            my $dest = rel_to_local( $m_dir, $f->{path} );
            my $sz   = file_size($dest);
            my $status =
              !defined($sz)
              ? 'MISSING'
              : !$f->{sha256} ? (
                defined( $f->{size} )
                  && $sz != $f->{size}
                ? 'FAIL'
                : 'NO_HASH'
              )
              : ( file_sha256($dest) eq $f->{sha256} ? 'PASS' : 'FAIL' );
            $counts{$status}++;
            printf "%-8s  %-22s  %s\n", $status, $m->{id}, $f->{path};
        }
    }

    print "-" x 89 . "\n";
    printf "SUMMARY: PASS=%d | FAIL=%d | MISSING=%d | NO_HASH=%d\n",
      @counts{qw(PASS FAIL MISSING NO_HASH)};
    exit( ( $counts{FAIL} > 0 || $counts{MISSING} > 0 ) ? 1 : 0 );
}

# ==============================================================================
# DRY-RUN SIZE MODE (Exact byte query via HF API + HEAD requests)
# ==============================================================================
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

# ==============================================================================
# MAIN (BUILD + DOWNLOAD)
# ==============================================================================
make_path( $base_dir, $models_dir );
$models_lock_fh = acquire_models_lock($models_dir) unless $skip_models;
my %failed_env;
my ( $can_build, $can_python ) = check_prereqs( \%failed_env );

# 1. Build C/C++ Infrastructure from YAML (non-fatal unless --fail-fast)
if ( !$skip_build && $can_build ) {
    for my $inf (@INFRA) {
        my $src   = File::Spec->catdir( $base_dir, $inf->{name} );
        my $build = File::Spec->catdir( $src,      'build' );

        if ( $resume && is_infra_built( $inf, $build ) ) {
            print "==> [RESUME] Skipping already-built engine: $inf->{name}\n";
            next;
        }

        eval {
            if ( -d File::Spec->catdir( $src, '.git' ) ) {
                run_cmd_retry( "git pull $inf->{name}",
                    'git', '-C', $src, 'pull', '--ff-only' );
                run_cmd_retry( "git submodule $inf->{name}",
                    'git', '-C', $src, 'submodule', 'update', '--init',
                    '--recursive' )
                  if $inf->{recursive};
            }
            else {
                my @clone = ( 'git', 'clone', '--depth', '1' );
                push @clone, '--recursive' if $inf->{recursive};
                run_cmd_retry( "git clone $inf->{name}",
                    @clone, $inf->{repo}, $src );
            }
            run_cmd( 'cmake', '-S', $src, '-B', $build,
                @{ $inf->{cmake} || [] } );
            my @build_cmd = (
                'cmake', '--build', $build, '--config', 'Release', '-j', $jobs
            );
            push @build_cmd, '--target', @{ $inf->{targets} }
              if @{ $inf->{targets} || [] };
            run_cmd(@build_cmd);
            write_stamp( File::Spec->catfile( $build, '.build_ok' ) );
        };
        if ( my $err = $@ ) {
            chomp $err;
            warn
"!!  [ERROR] Engine '$inf->{name}' build failed (non-fatal): $err\n";
            $failed_env{"engine:$inf->{name}"} = $err;
            die "ERROR: Aborting (--fail-fast) after engine build failure.\n"
              if $fail_fast;
        }
    }
}

# 2. Provision Python Venv from YAML (non-fatal unless --fail-fast)
if ( !$skip_python && %$py_cfg && $can_python ) {
    if ( $resume && is_venv_ready() ) {
        print
          "==> [RESUME] Skipping already-provisioned Python venv: $venv_dir\n";
    }
    else {
        eval {
            my $vpy = venv_exe('python');
            if ( !is_exe($vpy) ) {
                run_cmd( find_system_python() || 'python3',
                    '-m', 'venv', $venv_dir );
                $vpy = venv_exe('python');
            }
            run_cmd_retry( 'pip upgrade',
                $vpy, '-m', 'pip', 'install', '--upgrade', 'pip' );
            if ( @{ $py_cfg->{torch_pkgs} || [] } ) {
                my @cmd =
                  ( $vpy, '-m', 'pip', 'install', @{ $py_cfg->{torch_pkgs} } );
                push @cmd, ( '--index-url', $py_cfg->{index_url} )
                  if $py_cfg->{index_url};
                run_cmd_retry( 'pip torch', @cmd );
            }
            if ( @{ $py_cfg->{extra_pkgs} || [] } ) {
                run_cmd_retry( 'pip extra',
                    $vpy, '-m', 'pip', 'install', @{ $py_cfg->{extra_pkgs} } );
            }
            write_stamp( File::Spec->catfile( $venv_dir, '.venv_ok' ) );
        };
        if ( my $err = $@ ) {
            chomp $err;
            warn
              "!!  [ERROR] Python venv provisioning failed (non-fatal): $err\n";
            $failed_env{'python-venv'} = $err;
            die "ERROR: Aborting (--fail-fast) after Python venv failure.\n"
              if $fail_fast;
        }
    }
}

# 3. Resolve, Download & Run Automatic End-of-Batch Retry Passes
my ( %installed, %failed_models, @download_queue, @failed_resolve );

if ( !$skip_models ) {
    my $resolve_batch = sub {
        my ( $models_ref, $q_ref, $tag, $die_fast ) = @_;
        my @still_failed;
        for my $m (@$models_ref) {
            eval { resolve_model( $m, $q_ref, \%installed ); };
            if ( my $err = $@ ) {
                chomp $err;
                warn "!!  [$tag] Model '$m->{id}' resolution failed: $err\n";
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

        if ( my $inst = $installed{$id} ) {
            delete $installed{$id}
              if $inst->{type} eq 'python'
              || grep { $inst->{$_} && !-f $inst->{$_} }
              qw(default vae clip_l t5xxl);
        }
    }
}

# 4. Merge State & Conditionally Generate Quant-Aware Launcher (run_model.pl)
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

my $catalog;
if ( !$skip_models || ( !%failed_env && $has_runtime && !-f $launcher ) ) {
    $catalog = load_verified_ledger($state_file);
    $catalog->{$_} = $installed{$_} for keys %installed;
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
    my $llama_bin =
      resolve_engine_bin( File::Spec->catdir( $base_dir, 'llama.cpp', 'build' ),
        'llama-server' );
    my $sd_bin = resolve_engine_bin(
        File::Spec->catdir( $base_dir, 'stable-diffusion.cpp', 'build' ),
        'sd-cli' );
    my $vpy = venv_exe('python');

    open my $lfh, '>', $launcher or die "Cannot write $launcher: $!\n";
    printf $lfh "#!/usr/bin/env perl\nuse strict;\nuse warnings;\n"
      . "use File::Find qw(find);\nuse File::Spec;\n"
      . "my \$llama_bin = %s;\nmy \$sd_bin    = %s;\nmy \$venv_py   = %s;\n"
      . "my %%CATALOG = (\n",
      perl_sq($llama_bin), perl_sq($sd_bin), perl_sq($vpy);
    for my $id ( sort keys %$catalog ) {
        my $e     = $catalog->{$id};
        my @pairs = map { "$_ => " . perl_sq( $e->{$_} ) }
          grep { defined $e->{$_} } sort keys %$e;
        printf $lfh "    %s => { %s },\n", perl_sq($id), join( ', ', @pairs );
    }
    print $lfh <<'EOF';
);

sub launch {
    my (@cmd) = @_;
    if ($^O eq 'MSWin32') {
        my $rc = system(@cmd);
        die "launch failed: $!\n" if $rc < 0;
        exit($rc >> 8);
    }
    exec(@cmd) or die "exec failed: $!\n";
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
        return unless -f $_ && /\.gguf$/i && $_ !~ /mmproj/i;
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

if ($m->{type} eq 'llm') {
    my $gguf = pick_quant($m->{dir}, $quant_opt, $m->{default});
    my $port = $ENV{PORT} || 8080;
    my @cmd  = ($llama_bin, '-m', $gguf, split(/\s+/, $m->{flags}), '--host', '0.0.0.0', '--port', $port);
    push @cmd, ('--mmproj', $m->{mmproj}) if $m->{mmproj};
    push @cmd, @ARGV;
    print "==> Launching $id ($gguf) on port $port\n";
    launch(@cmd);
}
elsif ($m->{type} eq 'sd_flux' || $m->{type} eq 'sd_single') {
    my $is_flux = $m->{type} eq 'sd_flux';
    my @m_args  = $is_flux
      ? ('--diffusion-model', pick_quant($m->{dir}, $quant_opt, $m->{default}),
         '--vae', $m->{vae}, '--clip_l', $m->{clip_l}, '--t5xxl', $m->{t5xxl})
      : ('-m', $m->{default});
    my $prompt = shift @ARGV
      or die "Usage: $0 $id " . ($is_flux ? "[--quant Q8_0] " : "") . "\"prompt\" [output.png] [extra sd-cli args...]\n";
    my $out = shift @ARGV || "${id}_out.png";
    launch($sd_bin, @m_args, split(/\s+/, $m->{flags}), '-p', $prompt, '-o', $out, @ARGV);
}
elsif ($m->{type} eq 'python') {
    print "Model path: $m->{default}\nPython env: $venv_py\n";
}
EOF
    close $lfh;
    chmod 0755, $launcher unless $IS_WIN;

    print
      "\n==> Weights stored in: $models_dir\n==> Launcher updated: $launcher\n";
}

# 5. Failure Summary & Recovery Hint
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
