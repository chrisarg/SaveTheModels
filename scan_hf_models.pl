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
use Fcntl          qw(:flock);
use File::Basename qw(dirname);
use File::Path     qw(make_path);
use File::Spec;
use File::Temp   qw(tempfile);
use Getopt::Long qw(GetOptions);
use JSON::PP     qw(decode_json);
use POSIX        qw(_exit);
use Time::HiRes  qw(time sleep);
use YAML::Tiny;

=for portability
SaveTheModels keeps its discovery and weights-auditing stack portable across
Linux, macOS (darwin), BSD, and Windows (MSWin32) by relying solely on Perl 5
core modules, YAML::Tiny, and the external curl binary. Platform differences
are isolated behind $IS_WIN and $CAN_FORK ($Config{d_fork} rejects Windows
ithreads pseudo-fork) so the rest of the pipeline stays OS-agnostic.

=cut

my $IS_WIN   = ( $^O eq 'MSWin32' )            ? 1 : 0;
my $CAN_FORK = ( !$IS_WIN && $Config{d_fork} ) ? 1 : 0;   # True POSIX fork only

#=============================================================================
# SUBROUTINE: home_dir
# PURPOSE:    Resolve the current user's home directory across POSIX and
#             Windows environments with a safe current-directory fallback.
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
# PURPOSE:    Test whether a filesystem path is an existing regular executable
#             binary on the host OS.
# ARGS:       $p (scalar string) - Candidate filesystem path.
# RETURNS:    1 if $p is a regular executable file; 0 otherwise.
# THROWS:     None.
# SIDE FX:    Performs stat() on $p.
#=============================================================================
sub is_exe {
    my ($p) = @_;

    # Windows lacks POSIX execute bits; -x _ reuses the stat buffer from -f $p
    return defined($p) && -f $p && ( $IS_WIN || -x _ ) ? 1 : 0;
}

=for security
External commands must never pass through /bin/sh or cmd.exe because Hugging
Face query URLs contain '&', '%', and user-supplied search terms. On Windows,
has_tool() deliberately restricts extension probing to native PE images (.EXE,
.COM) and explicitly rejects .bat/.cmd shims so CreateProcess cannot invoke
cmd.exe behind Perl's back. On POSIX, capture_cmd() pairs pipe() + fork() with
indirect-object exec { $exe } $exe, @args to guarantee direct execvp(3)
execution without shell metacharacter parsing.

=cut

#=============================================================================
# SUBROUTINE: has_tool
# PURPOSE:    Locate an executable binary directly or along PATH without
#             accepting shell wrapper scripts on Windows.
# ARGS:       $name (scalar string) - Tool name (e.g. 'curl') or path.
# RETURNS:    Resolved executable path string on success; undef if not found.
# THROWS:     None.
# SIDE FX:    Reads PATH via File::Spec->path() and probes candidate files.
#=============================================================================
sub has_tool {
    my ($name) = @_;
    return undef unless defined $name && length $name;

    # Probe direct path if given, otherwise expand across non-empty PATH entries
    my @exts = $IS_WIN ? ( '', '.EXE', '.COM' ) : ('');
    my @bases =
        ( File::Spec->file_name_is_absolute($name) || $name =~ m{[\\/]} )
      ? ($name)
      : map { File::Spec->catfile( $_, $name ) }
      grep { defined && length } File::Spec->path();
    for my $b (@bases) {
        for my $ext (@exts) {
            my $p = "$b$ext";

            # DEFENSIVE: Never resolve .bat/.cmd shims on Windows — invoking
            # them routes arguments through cmd.exe, which splits URLs on '&'.
            next      if $IS_WIN && $p =~ /\.(?:bat|cmd)$/i;
            return $p if is_exe($p);
        }
    }
    return undef;
}

#=============================================================================
# SUBROUTINE: capture_cmd
# PURPOSE:    Run an external program without a shell and return its captured
#             STDOUT when it exits with status 0.
# ARGS:       @cmd - Command name/path followed by literal argument strings.
# RETURNS:    Captured STDOUT string ('' if empty) on exit 0; undef if the
#             executable is missing, process creation fails, or exit != 0.
# THROWS:     None (POSIX child calls POSIX::_exit(127) on dup/exec failure).
# SIDE FX:    Spawns child process; leaves child wait status in $?.
#=============================================================================
sub capture_cmd {
    my (@cmd) = @_;
    return undef unless @cmd;
    my $exe  = has_tool( $cmd[0] ) or return undef;
    my @args = @cmd[ 1 .. $#cmd ];

    # POSIX fast path: pipe + fork + indirect-object exec avoids /bin/sh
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
            exec {$exe} $exe, @args or _exit(127);    # Bypass /bin/sh and END{}
        }
        close $wfh;
        local $/;                                     # Slurp entire pipe stream
        my $out = <$rfh>;
        close $rfh;
        waitpid( $pid, 0 );
        return ( $? == 0 ) ? ( $out // '' ) : undef;
    }

    # Non-forking fallback (MSWin32): reject NUL/CR/LF before list-form '-|'
    # DEFENSIVE: Control characters in Win32 command-line assembly can truncate
    # C strings or inject unintended arguments in CRT argv parsers.
    for my $a ( $exe, @args ) {
        return undef if !defined($a) || $a =~ /[\x00\r\n]/;
    }
    my ( $out, $ok, $rc ) = ( undef, 0, -1 );
    if ( open my $fh, '-|', $exe, @args ) {
        local $/;
        $out = <$fh>;
        $ok  = close($fh);
        $rc  = $?;
    }
    $? = $rc;    # Preserve child wait status for caller diagnostics
    return $ok ? ( $out // '' ) : undef;
}

# Built-in lowercase Hugging Face Hub permissive license allowlist
my %DEFAULT_PERMISSIVE = map { $_ => 1 } qw(
  mit             apache-2.0      bsd-2-clause    bsd-3-clause
  isc             cc0-1.0         cc-by-4.0       bsl-1.0
  zlib            unlicense       wtfpl
  cdla-permissive-1.0             cdla-permissive-2.0
);

# Default CLI option state prior to GetOptions parsing
my $config_file  = 'ai_config.yaml';
my $out_yaml     = '';
my $models_dir   = '';
my $base_dir     = File::Spec->catdir( home_dir(), 'local-ai' );
my $tier_default = 'sweetspot';
my $kind_default = 'auto';
my $limit        = 50;
my $sort         = 'lastModified';
my ( $append_config, $dry_run, $inspect_files, $check_updates ) =
  ( 0, 0, 0, 0 );
my ( $include_gated, $api_license_flt, $help ) = ( 0, 0, 0 );
my $permissive_only = 1;
my ( $licenses_opt, $match_re, $exclude_re ) = ( '', '', '' );
my $timeout = 30;
my ( @authors, @searches, @filters, @extra_licenses );

#=============================================================================
# SUBROUTINE: print_help
# PURPOSE:    Print concise CLI usage and option summary to the target handle.
# ARGS:       $fh (filehandle/glob, optional) - Output stream; defaults to
#             *STDOUT.
# RETURNS:    Return value of print().
# THROWS:     None.
# SIDE FX:    Writes usage text to $fh.
#=============================================================================
sub print_help {
    my $fh = $_[0] || *STDOUT;
    print $fh <<'USAGE';
Usage: scan_hf_models.pl [options]

Scans Hugging Face for models not already present in ai_config.yaml.

Query & Filter Options:
  --config FILE          Path to ai_config.yaml (default: ai_config.yaml)
  --author ORG           HF author/org to scan (repeatable, e.g. --author Qwen)
  --search TERM          HF search substring (repeatable, e.g. --search GGUF)
  --filter TAG           HF Hub filter tag (repeatable, e.g. --filter gguf)
  --limit N              Max results per query (default: 50)
  --sort FIELD           Sort field: lastModified | downloads | likes | createdAt (default: lastModified)
  --match REGEX          Only include repo IDs matching REGEX
  --exclude REGEX        Exclude repo IDs matching REGEX
  --include-gated        Include gated repos (excluded by default)
  --allow-any-license    Do not restrict to permissive licenses (default: permissive only)
  --licenses LIST        Comma-separated permissive license IDs (replaces built-in allowlist)
  --add-license ID       Add an extra permissive license ID to allowlist (repeatable)
  --api-license-filter   Also pass license:<id> filters to /api/models queries
  --timeout SEC          curl timeout in seconds (default: 30)

Preview, Output & Update Options:
  --dry-run              Show found models and summary without writing files or downloading
  --inspect-files        Query /tree/main on candidates to report file count & size
  --tier NAME            Tier assigned to generated YAML entries (default: sweetspot)
  --kind KIND            Entry kind: auto | hf_gguf | hf_snapshot (default: auto)
  --out FILE             Write candidate YAML entries to FILE
  --append               Append new entries directly into --config
  --check-updates        Also check existing YAML repos for new/changed remote files
  --models-dir PATH      Local models dir for --check-updates (default: <dir>/models)
  --dir PATH             Base local-ai dir (default: ~/local-ai)
  -h, --help             Show this help message and exit
USAGE
}

GetOptions(
    'config=s'           => \$config_file,
    'out=s'              => \$out_yaml,
    'append'             => \$append_config,
    'dry-run'            => \$dry_run,
    'inspect-files'      => \$inspect_files,
    'check-updates'      => \$check_updates,
    'models-dir=s'       => \$models_dir,
    'dir=s'              => \$base_dir,
    'author=s'           => \@authors,
    'search=s'           => \@searches,
    'filter=s'           => \@filters,
    'tier=s'             => \$tier_default,
    'kind=s'             => \$kind_default,
    'limit=i'            => \$limit,
    'sort=s'             => \$sort,
    'include-gated'      => \$include_gated,
    'permissive-only!'   => \$permissive_only,
    'allow-any-license'  => sub { $permissive_only = 0; },
    'api-license-filter' => \$api_license_flt,
    'licenses=s'         => \$licenses_opt,
    'add-license=s'      => \@extra_licenses,
    'match=s'            => \$match_re,
    'exclude=s'          => \$exclude_re,
    'timeout=i'          => \$timeout,
    'help|h'             => \$help,
  )
  or do {
    warn "Run with --help for usage.\n";
    exit 2;
  };

if ($help) {
    print_help(*STDOUT);
    exit 0;
}

# Validate required action flags, enum options, and numeric lower bounds
die
"ERROR: Provide at least one --author, --search, or --filter (or use --check-updates).\n"
  unless @authors || @searches || @filters || $check_updates;

die
"ERROR: Invalid --kind '$kind_default' (expected auto, hf_gguf, or hf_snapshot).\n"
  unless $kind_default =~ /^(?:auto|hf_gguf|hf_snapshot)$/;

# DEFENSIVE: Clamp --limit and --timeout so 0 or negative values cannot pass
# --max-time 0 (infinite hang in curl) or request zero-row API pages.
$limit   = 1 if $limit < 1;
$timeout = 5 if $timeout < 5;

#=============================================================================
# SUBROUTINE: compile_re
# PURPOSE:    Precompile a user- or YAML-supplied regular expression with a
#             bounded length check and clean fatal diagnostics.
# ARGS:       $flag (scalar string) - Option or YAML field name for errors.
#             $pat  (scalar string) - Raw regex pattern (empty/undef allowed).
# RETURNS:    Compiled Regexp (qr//) reference, or undef if $pat is empty.
# THROWS:     Dies if $pat exceeds 512 chars or fails Perl regex compilation.
# SIDE FX:    None.
#=============================================================================
sub compile_re {
    my ( $flag, $pat ) = @_;
    return undef unless defined $pat && length $pat;

    # DEFENSIVE: Cap regex length and localize $@ so untrusted YAML patterns
    # cannot supply megabyte regexes or clobber outer exception state.
    die "ERROR: $flag regex exceeds 512 characters.\n" if length($pat) > 512;
    local $@;
    my $qr = eval { qr/$pat/ }
      or die "ERROR: Invalid $flag regex '$pat': $@";
    return $qr;
}

my $match_qr   = compile_re( '--match',   $match_re );
my $exclude_qr = compile_re( '--exclude', $exclude_re );

# Canonicalize filesystem paths and verify external curl availability
$config_file = File::Spec->canonpath($config_file);
$out_yaml    = File::Spec->canonpath($out_yaml) if length $out_yaml;
$base_dir    = File::Spec->canonpath($base_dir);
$models_dir  = File::Spec->canonpath( $models_dir
      || File::Spec->catdir( $base_dir, 'models' ) );

has_tool('curl')
  or die "ERROR: Required tool 'curl' not found in PATH.\n";

# Assemble active lowercase license allowlist (--licenses replaces built-ins;
# --add-license extends whichever base set was chosen)
my %allowed_licenses =
  length($licenses_opt)
  ? ( map { lc($_) => 1 } grep { length } split /\s*,\s*/, $licenses_opt )
  : %DEFAULT_PERMISSIVE;
$allowed_licenses{ lc($_) } = 1 for grep { length } @extra_licenses;

#=============================================================================
# SUBROUTINE: sanitize_print
# PURPOSE:    Strip ASCII C0 control characters and DEL from untrusted strings
#             before printing to terminals, warnings, or YAML comments.
# ARGS:       $s (scalar string, optional) - Input text; defaults to ''.
# RETURNS:    Sanitized string free of bytes 0x00..0x1F and 0x7F.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub sanitize_print {
    my $s = $_[0] // '';

    # DEFENSIVE: Neutralize ESC (\x1b) terminal control injection and CR/LF
    # log-line or YAML comment breakout from untrusted remote API payloads.
    $s =~ s/[\x00-\x1f\x7f]//g;
    return $s;
}

#=============================================================================
# SUBROUTINE: safe_repo
# PURPOSE:    Validate that a Hugging Face repository identifier strictly
#             conforms to a two-segment 'org/name' slug without dot traversal.
# ARGS:       $repo (scalar) - Candidate repository identifier.
# RETURNS:    1 if valid and safe for URL interpolation; 0 otherwise.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub safe_repo {
    my ($repo) = @_;
    return 0 unless defined $repo && !ref($repo);
    return 0 unless $repo =~ m{^([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$};
    my ( $org, $name ) = ( $1, $2 );

    # DEFENSIVE: [A-Za-z0-9._-]+ permits '.' and '..', which would traverse
    # URL paths (/api/models/org/../other) unless explicitly rejected.
    return 0 if $org =~ /^\.{1,2}$/ || $name =~ /^\.{1,2}$/;
    return 1;
}

#=============================================================================
# SUBROUTINE: safe_name
# PURPOSE:    Validate a single local directory/identifier token (such as a
#             model ID) so it cannot traverse paths or start with '-' or '.'.
# ARGS:       $val   (scalar)        - Candidate token to validate.
#             $label (scalar string) - Human-readable context for die message.
# RETURNS:    Validated $val string.
# THROWS:     Dies if $val is undef, a reference, or fails strict slug syntax.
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
# SUBROUTINE: file_size
# PURPOSE:    Return the exact byte length of a non-symlink regular file.
# ARGS:       $p (scalar string) - Filesystem path to inspect.
# RETURNS:    Non-negative integer byte count (including 0) if $p is a regular
#             non-symlink file; undef if missing, a directory, or a symlink.
# THROWS:     None.
# SIDE FX:    Performs lstat()/stat() on $p.
#=============================================================================
sub file_size {
    my ($p) = @_;

    # DEFENSIVE: Check !-l before -f so symlinks are rejected; -s _ reuses the
    # stat buffer and '// 0' ensures 0-byte truncated files return defined 0.
    return ( defined($p) && !-l $p && -f $p ) ? ( -s _ // 0 ) : undef;
}

=for security
Remote Hugging Face tree listings supply arbitrary relative file paths that map
into <--models-dir>/<model_id>. rel_to_local() enforces defense-in-depth containment:
it rejects control bytes, Windows drive prefixes, leading/trailing slashes, and
empty or dot segments; probes every intermediate prefix with -l to defeat
pre-planted symlink hops; and resolves the deepest existing ancestor via
Cwd::realpath() to guarantee the target stays strictly within $base. Paired
with File::Temp + atomic_replace(), file writes never follow symlinks or leave
truncated YAML outputs on crash or Windows file-locking contention.

=cut

#=============================================================================
# SUBROUTINE: rel_to_local
# PURPOSE:    Map an untrusted remote relative file path safely underneath a
#             local base directory while blocking traversal and symlinks.
# ARGS:       $base (scalar string) - Trusted local root directory for model.
#             $rel  (scalar string) - Relative file path from remote API.
# RETURNS:    Validated local filesystem path under $base.
# THROWS:     Dies if $rel is malformed, traverses '..', hits a symlink, or
#             resolves outside realpath($base).
# SIDE FX:    Calls lstat() and Cwd::realpath() against existing path prefixes.
#=============================================================================
sub rel_to_local {
    my ( $base, $rel ) = @_;

    # Reject empty strings, control chars, drive letters, and rooted/dir paths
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

    # Walk segment-by-segment so no intermediate directory can be a symlink
    my $cur = $base;
    for my $s (@segs) {
        $cur = File::Spec->catfile( $cur, $s );
        die "ERROR: Refusing symlink component '$cur'\n" if -l $cur;
    }

    # Verify canonical ancestor containment when $base already exists on disk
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

                # DEFENSIVE: On MSWin32, Cwd::realpath() emits '/' (or mixed
                # slashes) whereas File::Spec->catdir() emits '\' and strips
                # trailing slashes. Normalize Win32 separators/case and add
                # an explicit '/' boundary to block sibling-prefix escapes.
                my ( $cb, $cc ) = ( $real_base, $real_check );
                if ($IS_WIN) {
                    for ( $cb, $cc ) {
                        s{\\}{/}g;
                        s{^//\?/unc/}{//}i;
                        s{^//\?/}{};
                        s{([^:])/+$}{$1};
                        $_ = lc($_);
                    }
                }
                else {
                    s{(.)/+$}{$1} for ( $cb, $cc );
                }
                my $pfx = ( $cb =~ m{/$} ) ? $cb : "$cb/";
                die "ERROR: Resolved path escapes '$base'\n"
                  unless $cc eq $cb || index( $cc, $pfx ) == 0;
            }
        }
    }
    return $cur;
}

#=============================================================================
# SUBROUTINE: atomic_replace
# PURPOSE:    Atomically replace destination file $dst with staged file $src
#             across POSIX and Windows without clobbering symlinks.
# ARGS:       $src (scalar string) - Staged temporary file in same directory.
#             $dst (scalar string) - Final target path to create or overwrite.
# RETURNS:    1 on successful replacement; 0 on failure or if $dst is symlink.
# THROWS:     None.
# SIDE FX:    Renames/replaces files on disk; optionally loads Win32API::File.
#=============================================================================
sub atomic_replace {
    my ( $src, $dst ) = @_;
    return 0 if -l $dst;
    return 1 if rename( $src, $dst );

    # DEFENSIVE: Standard Win32 CRT rename() fails with EACCES/EEXIST when $dst
    # already exists. Try Win32API::File::MoveFileEx first; otherwise stage $dst
    # aside to a unique .bak file and roll back if the second rename fails
    # (never unlink $dst before $src is safely in place).
    if ( $IS_WIN && -e $dst ) {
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
# SUBROUTINE: atomic_write_raw
# PURPOSE:    Write raw untranslated bytes to a sibling O_EXCL temp file and
#             atomically promote it into $path.
# ARGS:       $path    (scalar string) - Destination file path.
#             $content (scalar string) - Exact byte payload to persist.
# RETURNS:    Void (dies on failure).
# THROWS:     Dies if $path is a symlink or temp write/close/rename fails.
# SIDE FX:    Creates parent directories if missing; writes and renames files.
#=============================================================================
sub atomic_write_raw {
    my ( $path, $content ) = @_;
    die "ERROR: Refusing to write through symlink '$path'\n" if -l $path;
    my $dir = dirname($path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    # Stage inside $dir so rename() stays on the same filesystem mount
    my ( $tfh, $tmp ) = tempfile( '.tmp.XXXXXXXX', DIR => $dir, UNLINK => 0 );
    binmode $tfh;    # Prevent CRLF translation on MSWin32
    my $wrote  = print $tfh $content;
    my $closed = close $tfh;

    if ( !$wrote || !$closed || !atomic_replace( $tmp, $path ) ) {
        unlink $tmp;
        die "ERROR: Cannot finalize '$path': $!\n";
    }
}

#=============================================================================
# SUBROUTINE: url_encode
# PURPOSE:    Percent-encode query parameter values for Hugging Face API URLs.
# ARGS:       $str (scalar string, optional) - Raw query parameter text.
# RETURNS:    URI-encoded ASCII string (preserving unreserved + ':').
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub url_encode {
    my $str = $_[0] // '';

    # Preserve ':' unescaped for 'filter=license:<id>' Hub query filters
    $str =~ s/([^A-Za-z0-9\-_.~:])/sprintf('%%%02X', ord($1))/ge;
    return $str;
}

#=============================================================================
# SUBROUTINE: is_https_url
# PURPOSE:    Verify that a URL uses the https:// scheme and contains no
#             whitespace or ASCII control characters.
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
# PURPOSE:    Test whether a URL points strictly to the huggingface.co host
#             so bearer credentials are never sent to third-party origins.
# ARGS:       $url (scalar string) - Candidate URL.
# RETURNS:    1 if origin is https://huggingface.co; 0 otherwise.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub is_hf_url {
    my ($url) = @_;

    # Boundary (?:/|$) blocks lookalike hosts (https://huggingface.co.evil.tld)
    return defined($url)
      && $url =~ m{^https://huggingface\.co(?:/|$)}i ? 1 : 0;
}

=for security
Passing HF_TOKEN via 'curl -H "Authorization: Bearer ..."' exposes secret
tokens in /proc/<pid>/cmdline and 'ps aux' output to every local user on POSIX
systems. make_hf_curl_cfg() instead writes the Authorization header into an
O_EXCL mode-0600 temporary config file passed via 'curl -K', scoped strictly
to https://huggingface.co URLs and unlinked immediately after curl exits. All
curl calls also pass '-g --proto =https --proto-redir =https --' to disable
bracket/brace URL globbing, block HTTP or file:// redirect downgrades, and
stop option parsing before the URL argument.

=cut

#=============================================================================
# SUBROUTINE: make_hf_curl_cfg
# PURPOSE:    Materialize a mode-0600 temporary curl -K config file carrying
#             the HF_TOKEN Bearer header when querying huggingface.co.
# ARGS:       $url (scalar string) - Target request URL.
# RETURNS:    List ($cfg_path, '-K', $cfg_path) when auth applies; (undef, ())
#             when $url is non-HF or $ENV{HF_TOKEN} is unset/empty.
# THROWS:     Dies if HF_TOKEN contains NUL/CR/LF or temp file write fails.
# SIDE FX:    Creates a mode-0600 temp file in TMPDIR that caller must unlink.
#=============================================================================
sub make_hf_curl_cfg {
    my ($url) = @_;
    return ( undef, () )
      unless is_hf_url($url) && defined $ENV{HF_TOKEN} && length $ENV{HF_TOKEN};
    my $tok = $ENV{HF_TOKEN};

    # DEFENSIVE: Reject NUL/CR/LF and escape quotes/backslashes so HF_TOKEN
    # cannot inject extra curl config directives (such as 'output = ...').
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
# SUBROUTINE: fetch_json
# PURPOSE:    Fetch an HTTPS JSON endpoint via curl with bounded timeouts,
#             up to 3 retry attempts, and automatic auth tempfile cleanup.
# ARGS:       $url (scalar string) - HTTPS endpoint URL.
# RETURNS:    Decoded Perl data structure (hashref or arrayref) from JSON::PP.
# THROWS:     Dies if $url is non-HTTPS or all 3 curl/JSON attempts fail.
# SIDE FX:    Performs HTTPS network I/O, temporary file I/O, and brief sleeps.
#=============================================================================
sub fetch_json {
    my ($url) = @_;
    die "ERROR: Refusing non-HTTPS URL: '" . sanitize_print($url) . "'\n"
      unless is_https_url($url);

    # Cap TCP handshake timeout at 30s even when transfer --timeout is larger
    my $conn_to  = $timeout < 30 ? $timeout : 30;
    my $last_err = '';
    for my $attempt ( 1 .. 3 ) {
        my ( $cfg_path, @auth ) = make_hf_curl_cfg($url);
        my $raw = capture_cmd(
            'curl',          '-fsSLg', '--proto',           '=https',
            '--proto-redir', '=https', '--connect-timeout', $conn_to,
            '--max-time',    $timeout, @auth,               '--',
            $url
        );
        unlink $cfg_path if defined $cfg_path;    # Purge token file immediately
        if ( defined $raw && length $raw ) {
            local $@;
            my $parsed;
            my $ok = eval { $parsed = decode_json($raw); 1 };
            return $parsed if $ok;
            chomp( $last_err = $@ || 'JSON decode failed' );
        }
        else {
            $last_err = "curl exit " . ( $? >> 8 );
        }
        sleep($attempt) if $attempt < 3;          # 1s, then 2s linear backoff
    }
    die "curl/JSON request failed for "
      . sanitize_print($url)
      . " ($last_err)\n";
}

=for security
Hugging Face model cards expose user-controlled license metadata in three
places: cardData.license (scalar or multi-license array), top-level license,
and tags entries prefixed with 'license:'. normalize_license() restricts every
accepted token to ^[a-z0-9.+_-]+$ so a malicious cardData.license containing
embedded newlines or colons cannot break out of '# license: ...' comments and
inject top-level 'infra:' or 'python:' build directives when --append writes
to ai_config.yaml. When cardData.license is an array, extract_license()
prefers the first entry present in %allowed_licenses so dual-licensed repos
(e.g. [cc-by-nc-4.0, apache-2.0] or [apache-2.0, custom]) resolve to their
permissive grant before falling back to the primary element.

=cut

#=============================================================================
# SUBROUTINE: normalize_license
# PURPOSE:    Canonicalize a raw Hugging Face license string or tag into a
#             strict lowercase SPDX-style token safe for YAML emission.
# ARGS:       $raw (scalar) - Raw license value or 'license:<id>' tag.
# RETURNS:    Validated lowercase license token, or '' if missing/unsafe.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub normalize_license {
    my ($raw) = @_;
    return '' unless defined $raw && !ref($raw);
    my $lic = lc($raw);
    $lic =~ s/[\x00-\x1f\x7f]+/ /g;
    $lic =~ s/^\s+|\s+$//g;
    $lic =~ s/^license://;

    # DEFENSIVE: Reject anything outside strict identifier characters to block
    # YAML structure or comment-breakout injection from untrusted Hub metadata.
    return '' unless $lic =~ /^[a-z0-9.+_-]+$/;
    return $lic;
}

#=============================================================================
# SUBROUTINE: extract_license
# PURPOSE:    Extract the canonical license identifier from a Hugging Face
#             /api/models entry across cardData, top-level, and tag fields.
# ARGS:       $item (hashref) - Decoded model object from /api/models.
# RETURNS:    Lowercase normalized license ID, or 'none' if none is found.
# THROWS:     None.
# SIDE FX:    Reads package-scoped %allowed_licenses for array prioritization.
#=============================================================================
sub extract_license {
    my ($item) = @_;

    # 1. Prefer cardData.license (favoring any allowlisted license in arrays)
    if ( ref( $item->{cardData} ) eq 'HASH'
        && defined $item->{cardData}{license} )
    {
        my $val  = $item->{cardData}{license};
        my @vals = grep { length }
          map { normalize_license($_) }
          ( ref($val) eq 'ARRAY' ? @$val : ($val) );
        if (@vals) {
            for my $n (@vals) { return $n if $allowed_licenses{$n}; }
            return $vals[0];
        }
    }

    # 2. Fall back to top-level 'license' field if populated
    my $top = normalize_license( $item->{license} );
    return $top if length $top;

    # 3. Fall back to 'license:<id>' entries inside the tags list
    if ( ref( $item->{tags} ) eq 'ARRAY' ) {
        for my $t ( @{ $item->{tags} } ) {
            if ( defined $t && !ref($t) && $t =~ /^license:/i ) {
                my $n = normalize_license($t);
                return $n if length $n;
            }
        }
    }
    return 'none';
}

#=============================================================================
# SUBROUTINE: fetch_repo_files
# PURPOSE:    Retrieve the recursive file list, byte sizes, and LFS SHA256
#             digests for the 'main' branch of a Hugging Face model repo.
# ARGS:       $repo (scalar string) - Validated 'org/name' repository slug.
# RETURNS:    Arrayref of hashrefs: { path => ..., size => ..., sha256 => ... }.
# THROWS:     Dies if $repo is invalid, fetch_json fails, or JSON is non-array.
# SIDE FX:    Queries https://huggingface.co/api/models/<repo>/tree/main.
#=============================================================================
sub fetch_repo_files {
    my ($repo) = @_;
    die "Invalid Hugging Face repo '$repo'\n" unless safe_repo($repo);
    my $url =
      "https://huggingface.co/api/models/$repo/tree/main?recursive=true";
    my $tree = fetch_json($url);
    die "unexpected JSON response\n" unless ref($tree) eq 'ARRAY';

    # Prefer LFS payload size over the small Git LFS pointer size when present
    return [
        map {
            my $lfs = ref( $_->{lfs} ) eq 'HASH' ? $_->{lfs} : {};
            {
                path   => $_->{path}   // '',
                size   => $lfs->{size} // $_->{size},
                sha256 => lc( $lfs->{oid} // '' ),
            }
        } grep { ref($_) eq 'HASH' && ( $_->{type} // '' ) eq 'file' } @$tree
    ];
}

#=============================================================================
# SUBROUTINE: inspect_repo_tree
# PURPOSE:    Non-fatally inspect a candidate repository's remote file tree to
#             detect .gguf weights, total file count, and aggregate byte size.
# ARGS:       $repo (scalar string) - Candidate 'org/name' repository slug.
# RETURNS:    Three-element list: ($has_gguf, $file_count, $total_bytes);
#             returns (undef, 0, 0) and warns if the tree query fails.
# THROWS:     None (traps fetch_repo_files exceptions via eval).
# SIDE FX:    Network I/O via fetch_repo_files(); warns to STDERR on failure.
#=============================================================================
sub inspect_repo_tree {
    my ($repo) = @_;
    local $@;
    my $files;
    my $ok = eval { $files = fetch_repo_files($repo); 1 };
    if ( !$ok ) {
        chomp( my $err = $@ || 'unknown error' );
        warn "    [warn tree] " . sanitize_print($repo) . ": $err\n";
        return ( undef, 0, 0 );
    }
    my ( $has_gguf, $bytes ) = ( 0, 0 );
    for my $f (@$files) {
        $has_gguf = 1 if $f->{path} =~ /\.gguf$/i;
        $bytes += $f->{size} // 0;
    }
    return ( $has_gguf, scalar(@$files), $bytes );
}

#=============================================================================
# SUBROUTINE: infer_kind_fast
# PURPOSE:    Heuristically classify a candidate repo as 'hf_gguf' or
#             'hf_snapshot' from its slug and Hub tags without extra API calls.
# ARGS:       $repo (scalar string) - Repository 'org/name' slug.
#             $item (hashref)       - /api/models metadata hashref.
# RETURNS:    'hf_gguf' or 'hf_snapshot'.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub infer_kind_fast {
    my ( $repo, $item ) = @_;
    return 'hf_gguf' if $repo =~ /gguf/i;
    return 'hf_gguf'
      if ref( $item->{tags} ) eq 'ARRAY'
      && grep { defined $_ && !ref($_) && lc($_) eq 'gguf' } @{ $item->{tags} };
    return 'hf_snapshot';
}

#=============================================================================
# SUBROUTINE: make_id
# PURPOSE:    Derive a clean lowercase catalog model ID from an 'org/name'
#             Hugging Face slug.
# ARGS:       $repo (scalar string) - Repository identifier.
# RETURNS:    Non-empty lowercase slug safe for filesystem directory names.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub make_id {
    my $id = lc( $_[0] // '' );
    $id =~ s{^[^/]+/}{};           # Drop 'org/' namespace prefix
    $id =~ s{[^a-z0-9._-]+}{-}g;
    $id =~ s{^[.-]+|-+$}{}g;       # Strip leading dots/hyphens & trailing '-'

    # DEFENSIVE: Guarantee a safe non-dot identifier even on degenerate inputs
    $id = 'model' if !length($id) || $id eq '.' || $id eq '..';
    return $id;
}

#=============================================================================
# SUBROUTINE: yaml_escape
# PURPOSE:    Format a scalar string as a double-quoted YAML scalar with
#             explicit backslash/control escaping and control-byte stripping.
# ARGS:       $v (scalar string, optional) - Raw scalar value.
# RETURNS:    Double-quoted YAML-safe scalar literal.
# THROWS:     None.
# SIDE FX:    None.
#=============================================================================
sub yaml_escape {
    my $v   = $_[0] // '';
    my %esc = (
        '\\' => '\\\\',
        '"'  => '\\"',
        "\r" => '\\r',
        "\n" => '\\n',
        "\t" => '\\t',
    );
    $v =~ s/([\\"\r\n\t])/$esc{$1}/g;
    $v =~ s/[\x00-\x1f\x7f]//g;
    return qq{"$v"};
}

# Load ai_config.yaml and index all already-cataloged repositories and IDs
my $yaml_doc = YAML::Tiny->read($config_file)
  or die "ERROR: Cannot read '$config_file': " . YAML::Tiny->errstr . "\n";
my $cfg = $yaml_doc->[0];
die "ERROR: '$config_file' root must be a YAML mapping.\n"
  unless ref($cfg) eq 'HASH';
my $defaults = ref( $cfg->{defaults} ) eq 'HASH' ? $cfg->{defaults} : {};
die "ERROR: '$config_file' 'models' must be a YAML list.\n"
  if defined $cfg->{models} && ref( $cfg->{models} ) ne 'ARRAY';
my @existing_models = grep { ref($_) eq 'HASH' } @{ $cfg->{models} || [] };

# Index both direct 'repo' slugs and HF repos referenced via component URLs
# (e.g. sd_single model_url or sd_flux vae_url/clip_l_url/t5xxl_url)
my ( %known_repos, %known_ids );
for my $m (@existing_models) {
    $known_ids{ $m->{id} } = 1 if defined $m->{id};
    $known_repos{ lc( $m->{repo} ) } = $m
      if defined $m->{repo} && length $m->{repo};
    for my $k (qw(model_url vae_url clip_l_url t5xxl_url)) {
        $known_repos{ lc($1) } = $m
          if defined $m->{$k}
          && $m->{$k} =~ m{huggingface\.co/([^/]+/[^/?#]+)};
    }
}

=for architecture
Discovery expands (@authors || undef) x (@searches || undef) into Cartesian
/api/models queries so callers can scan multiple orgs across multiple keyword
terms in one run, deduplicating results case-insensitively through
%seen_candidates. In --dry-run (without --inspect-files), kind auto-detection
uses fast name/tag heuristics to avoid N+1 tree queries; when writing entries
or when --inspect-files is requested, inspect_repo_tree() checks /tree/main
directly so repos housing .gguf weights without a 'gguf' tag still receive
kind: hf_gguf. Appending via --append never round-trips ai_config.yaml through
YAML::Tiny->write() (which would strip user comments); instead, it locks the
file, verifies that 'models:' is the final top-level YAML key, and atomically
rewrites the original bytes plus the newly formatted entries.

=cut

# Build Cartesian /api/models query URLs from --author, --search, and --filter
my @queries;
if ( @authors || @searches || @filters ) {
    for my $a ( @authors ? @authors : (undef) ) {
        for my $s ( @searches ? @searches : (undef) ) {
            my @qs = ( "limit=" . int($limit), "sort=" . url_encode($sort) );
            push @qs, "author=" . url_encode($a) if defined $a;
            push @qs, "search=" . url_encode($s) if defined $s;
            push @qs, map { "filter=" . url_encode($_) } @filters;
            push @qs, map { "filter=" . url_encode("license:$_") }
              sort keys %allowed_licenses
              if $permissive_only && $api_license_flt;
            push @queries,
              "https://huggingface.co/api/models?" . join( '&', @qs );
        }
    }
}

my ( %seen_candidates, @new_entries );
my %stats =
  map { $_ => 0 } qw(known gated license regex candidates total_bytes);

print "==> Mode: "
  . ( $dry_run ? "DRY-RUN (no files written or downloaded)" : "SCAN" ) . "\n";

# Execute each search query and filter candidate repositories
for my $q_url (@queries) {
    print "==> Querying: $q_url\n";
    local $@;
    my $rows;
    my $ok = eval { $rows = fetch_json($q_url); 1 };
    if ( !$ok || ref($rows) ne 'ARRAY' ) {
        my $err = !$ok ? ( $@ || 'unknown error' ) : 'unexpected JSON';
        chomp $err;
        warn "WARN: Query failed ($q_url): $err\n";
        next;
    }

    for my $item (@$rows) {
        next unless ref($item) eq 'HASH';
        my $repo = $item->{id} // '';
        next unless safe_repo($repo);
        my $lc_repo = lc($repo);

        # Deduplicate against ai_config.yaml and earlier queries in this run
        if ( $known_repos{$lc_repo} ) {
            $stats{known}++ unless $seen_candidates{$lc_repo};
            next;
        }
        next if $seen_candidates{$lc_repo}++;

        # Apply gated, license allowlist, and --match / --exclude regex gates
        if ( !$include_gated && $item->{gated} ) {
            $stats{gated}++;
            print "    [skip gated]   $repo\n";
            next;
        }

        my $lic = extract_license($item);
        if ( $permissive_only && !$allowed_licenses{$lic} ) {
            $stats{license}++;
            print "    [skip lic:$lic] $repo\n";
            next;
        }

        if ( defined($match_qr) && $repo !~ $match_qr ) {
            $stats{regex}++;
            next;
        }
        if ( defined($exclude_qr) && $repo =~ $exclude_qr ) {
            $stats{regex}++;
            print "    [skip regex]   $repo\n";
            next;
        }

        # Probe /tree/main when sizes are requested or writing auto-kind YAML
        my ( $has_gguf, $file_count, $tree_bytes ) =
          ( $inspect_files || ( $kind_default eq 'auto' && !$dry_run ) )
          ? inspect_repo_tree($repo)
          : ( undef, 0, 0 );

        my $kind =
            ( $kind_default ne 'auto' ) ? $kind_default
          : defined($has_gguf) ? ( $has_gguf ? 'hf_gguf' : 'hf_snapshot' )
          :                      infer_kind_fast( $repo, $item );

        # Disambiguate colliding model IDs across different HF organizations
        my ( $id, $suffix ) = ( make_id($repo), 2 );
        my $base_id = $id;
        $id = "$base_id-" . $suffix++ while $known_ids{$id};
        $known_ids{$id} = 1;

        my $entry = {
            id      => $id,
            tier    => $tier_default,
            kind    => $kind,
            repo    => $repo,
            license => $lic,
            (
                $kind eq 'hf_gguf'
                ? (
                    default_quant => '(?i)(?:UD-Q4_K_XL|Q4_K_M).*\.gguf$',
                    flags         => '-ngl 99 -fa on',
                  )
                : ()
            ),
        };

        push @new_entries, $entry;
        $stats{candidates}++;
        $stats{total_bytes} += $tree_bytes;

        my $sz_str =
          $inspect_files
          ? sprintf( " (%d files, %.2f GB)",
            $file_count, $tree_bytes / ( 1024**3 ) )
          : '';
        my $mod_str = sanitize_print( $item->{lastModified} // 'unknown' );
        printf "    [NEW %-11s] %-40s (lic: %-12s mod: %s)%s\n",
          $kind, $repo, $lic, $mod_str, $sz_str;
    }
}

print "\n==> Found "
  . scalar(@new_entries)
  . " new permissive candidate model(s).\n";
printf
"==> Summary: %d new | %d already in config | %d skipped (license) | %d skipped (gated) | %d skipped (regex)\n",
  @stats{qw(candidates known license gated regex)};
printf "==> Inspected size across candidates: %.2f GB\n",
  $stats{total_bytes} / ( 1024**3 )
  if $inspect_files && @new_entries;

# Format candidate YAML blocks and preview, write --out, or --append to config
if (@new_entries) {
    my $yaml_snippet = '';
    for my $e (@new_entries) {
        if ( defined $e->{license} && length $e->{license} ) {
            my $safe_lic = sanitize_print( $e->{license} );
            $yaml_snippet .= "  # license: $safe_lic\n" if length $safe_lic;
        }
        for my $k (qw(id tier kind repo default_quant flags)) {
            next unless defined $e->{$k};
            my $pfx = ( $k eq 'id' ) ? '  - ' : '    ';
            $yaml_snippet .= "$pfx$k: " . yaml_escape( $e->{$k} ) . "\n";
        }
        $yaml_snippet .= "\n";
    }

    if ($dry_run) {
        print "\n--- Dry-Run YAML Preview (not written) ---\nmodels:\n"
          . $yaml_snippet;
    }
    else {
        if ( length $out_yaml ) {
            atomic_write_raw( $out_yaml, "models:\n" . $yaml_snippet );
            print "==> Wrote candidate YAML to $out_yaml\n";
        }

        if ($append_config) {

            # DEFENSIVE: Lock and read raw bytes so comments in ai_config.yaml
            # survive intact, and confirm 'models:' is the final top-level key
            # so list items cannot attach under 'python:' or 'infra:'.
            die "ERROR: Refusing to modify symlink '$config_file'\n"
              if -l $config_file;
            open my $rfh, '<:raw', $config_file
              or die "ERROR: Cannot read '$config_file': $!\n";
            flock( $rfh, LOCK_EX );
            local $/;
            my $orig = <$rfh> // '';
            close $rfh;

            my $last_top = '';
            while ( $orig =~ /^([A-Za-z_][A-Za-z0-9_-]*)\s*:/mg ) {
                $last_top = $1;
            }
            die
"ERROR: Cannot safely --append to '$config_file': final top-level YAML key is '$last_top', expected 'models'.\n"
              unless $last_top eq 'models';

            my $sep =
              ( length($orig) && substr( $orig, -1 ) ne "\n" )
              ? "\n\n"
              : "\n";
            my $updated =
                $orig
              . $sep
              . "# Added by scan_hf_models.pl (permissive licenses)\n"
              . $yaml_snippet;
            atomic_write_raw( $config_file, $updated );
            print "==> Appended "
              . scalar(@new_entries)
              . " model(s) to $config_file\n";
        }
    }
}

=for maintenance
--check-updates must apply the exact same file-selection predicates as
setup_ai.pl: for both hf_gguf and sd_flux repos, non-mmproj weights must match
quant_regex (defaulting to defaults.quant_regex, then '(?i)\.gguf$') without
matching exclude_regex, while multimodal projectors match mmproj; hf_snapshot
repos compare every file in the tree. Local existence and byte length come
from file_size(), which returns defined 0 on 0-byte truncated files so partial
or zeroed files report 'size differs' rather than silently passing.

=cut

# Audit cataloged Hugging Face repos against local files in --models-dir
if ($check_updates) {
    print "\n==> Checking existing models for remote tree changes...\n";
    for my $m (@existing_models) {
        next unless defined $m->{repo} && length $m->{repo};
        my $safe_r = sanitize_print( $m->{repo} );
        local $@;
        my $files;
        my $ok = eval { $files = fetch_repo_files( $m->{repo} ); 1 };
        if ( !$ok ) {
            chomp( my $err = $@ || 'unknown error' );
            warn "WARN: Could not inspect $safe_r: $err\n";
            next;
        }

        # Compile per-model / global selection regexes and resolve model dir
        my $kind = $m->{kind} // '';
        my ( $q_qr, $ex_qr, $mm_qr, $m_dir );
        $ok = eval {
            $q_qr = compile_re( 'quant_regex',
                $m->{quant_regex} // $defaults->{quant_regex}
                  // '(?i)\.gguf$' );
            $ex_qr = compile_re( 'exclude_regex',
                $m->{exclude_regex} // $defaults->{exclude_regex} // '' );
            $mm_qr = compile_re( 'mmproj', $m->{mmproj} // '' );
            my $mid =
              safe_name( $m->{id} // make_id( $m->{repo} ), 'model id' );
            $m_dir = File::Spec->catdir( $models_dir, $mid );
            1;
        };
        if ( !$ok ) {
            chomp( my $err = $@ || 'invalid config' );
            warn "WARN: Skipping $safe_r: $err\n";
            next;
        }

        # Diff filtered remote files against validated local paths and sizes
        my @changed;
        for my $f (@$files) {
            my $rel = $f->{path};
            if ( $kind eq 'hf_gguf' || $kind eq 'sd_flux' ) {
                my $is_q =
                     $rel =~ $q_qr
                  && $rel !~ /mmproj/i
                  && ( !defined($ex_qr) || $rel !~ $ex_qr );
                my $is_mm = defined($mm_qr) && $rel =~ $mm_qr;
                next unless $is_q || $is_mm;
            }

            my $local_path;
            $ok = eval { $local_path = rel_to_local( $m_dir, $rel ); 1 };
            if ( !$ok ) {
                chomp( my $err = $@ || 'unsafe path' );
                warn "WARN: Skipping unsafe remote file in $safe_r: $err\n";
                next;
            }
            my $disp_rel = sanitize_print($rel);
            my $local_sz = file_size($local_path);
            if ( !defined $local_sz ) {
                push @changed, "$disp_rel (not downloaded locally)";
            }
            elsif ( defined $f->{size} && $local_sz != $f->{size} ) {
                push @changed,
                  "$disp_rel (size differs: local=$local_sz remote=$f->{size})";
            }
        }
        if (@changed) {
            my $disp_id = sanitize_print( $m->{id} // '' );
            print "  [UPDATE] $disp_id ($safe_r):\n";
            print "    - $_\n" for @changed;
        }
    }
}

__END__

=head1 NAME

scan_hf_models.pl - Discover permissively licensed Hugging Face models and audit local SaveTheModels catalogs

=head1 VERSION

This documentation refers to C<scan_hf_models.pl> (SaveTheModels) version 1.0 (2026).

=head1 USAGE

    # Preview recent permissive models from a Hugging Face organization:
    ./scan_hf_models.pl --config ai_config.yaml --author Qwen --limit 30 --dry-run

    # Inspect candidate file trees to report exact file counts and GB sizes:
    ./scan_hf_models.pl --config ai_config.yaml \
        --author banyohavlusu23 \
        --search Qwen4-35B-A3B-Fable-5-Coding-Distilled-GGUF \
        --inspect-files --dry-run

    # Wide search excluding 70B+ parameter models, staged to a review YAML file:
    ./scan_hf_models.pl --config ai_config.yaml \
        --search Coding --search MoE --filter gguf \
        --sort downloads --limit 100 \
        --exclude '(?i)(70b|120b|235b|405b|671b)' \
        --tier moe --out candidates.yaml

    # Append vetted candidates directly to ai_config.yaml:
    ./scan_hf_models.pl --config ai_config.yaml \
        --author answerdotai --licenses mit,apache-2.0 \
        --tier encoders --append

    # Audit already-cataloged repositories for new or changed remote files:
    ./scan_hf_models.pl --config ai_config.yaml \
        --models-dir /mnt/storage/ai-models --check-updates

    # Windows (Strawberry Perl + built-in curl.exe):
    perl scan_hf_models.pl --config ai_config.yaml --author Qwen --dry-run

=head1 REQUIRED ARGUMENTS

At least one query or audit action flag must be supplied (unless C<-h> or
C<--help> is specified):

=over 4

=item * One or more of C<--author>, C<--search>, or C<--filter> to scan Hugging Face; and/or

=item * C<--check-updates> to audit repositories already listed in C<--config>.

=back

=head1 OPTIONS

=head2 Query and Filtering Options

=over 4

=item C<--config FILE>

Path to the existing YAML catalog used to deduplicate already-configured
repositories and as the target file for C<--append> and C<--check-updates>
(default: C<ai_config.yaml>).

=item C<--author ORG>

Hugging Face user or organization to scan (repeatable, e.g.,
C<--author Qwen --author unsloth>).

=item C<--search TERM>

Substring query passed to C</api/models> (repeatable, e.g.,
C<--search GGUF --search Coding>).

=item C<--filter TAG>

Hugging Face Hub filter tag passed to C</api/models> (repeatable, e.g.,
C<--filter gguf>).

=item C<--limit N>

Maximum number of repositories returned per API query (default: C<50>; values
below C<1> are clamped to C<1>).

=item C<--sort FIELD>

Result ordering on Hugging Face: C<lastModified>, C<downloads>, C<likes>, or
C<createdAt> (default: C<lastModified>).

=item C<--match REGEX>

Perl regular expression (up to 512 characters); only repository IDs
(C<org/repo>) matching this pattern are retained.

=item C<--exclude REGEX>

Perl regular expression (up to 512 characters); repository IDs matching this
pattern are skipped.

=item C<--include-gated>

Include gated repositories that require manual license acceptance on Hugging
Face (excluded by default).

=item C<--permissive-only> / C<--no-permissive-only>

Enable or disable permissive-license allowlist filtering (default:
C<--permissive-only> enabled). Passing C<--no-permissive-only> accepts
repositories regardless of license metadata.

=item C<--allow-any-license>

Shorthand alias for C<--no-permissive-only>; disables license filtering so
repositories with non-permissive, custom, or missing (C<none>) licenses are
included.

=item C<--licenses LIST>

Comma-separated list of lowercase Hugging Face license identifiers that
B<replaces> the built-in permissive allowlist (for example,
C<--licenses mit,apache-2.0>).

=item C<--add-license ID>

Add an extra lowercase license identifier onto the active allowlist
(repeatable).

=item C<--api-license-filter>

Append C<< filter=license:<id> >> query parameters directly to C</api/models>
requests in addition to client-side license verification (active only when
permissive-only filtering is enabled).

=item C<--timeout SEC>

Maximum C<curl> request timeout in seconds for each Hugging Face API call
(default: C<30>; values below C<5> are clamped to C<5>, with TCP
C<--connect-timeout> capped at C<30> seconds and up to 3 automatic attempts).

=back

=head2 Preview, Output, and Update Options

=over 4

=item C<--dry-run>

Preview mode: prints discovered candidates, skip summary counts, and generated
YAML to standard output without writing C<--out>, modifying C<--config>, or
downloading weights. Uses fast name/tag C<kind> inference unless
C<--inspect-files> is also passed.

=item C<--inspect-files>

Query C</tree/main?recursive=true> on each candidate repository to detect
C<.gguf> files directly and report exact file counts and aggregate size in GB.

=item C<--tier NAME>

Tier label assigned to newly generated YAML entries (default: C<sweetspot>).

=item C<--kind KIND>

Entry kind assigned to generated YAML blocks: C<auto>, C<hf_gguf>, or
C<hf_snapshot> (default: C<auto>). Generated C<hf_gguf> entries set
C<default_quant> to C<(?i)(?:UD-Q4_K_XL|Q4_K_M).*\.gguf$> and C<flags> to
C<-ngl 99 -fa on>.

=item C<--out FILE>

Atomically write candidate entries as a standalone LF-formatted YAML file for
review before merging into C<ai_config.yaml> (suppressed under C<--dry-run>).

=item C<--append>

Lock and atomically append newly discovered LF-formatted YAML entries to the
end of C<--config> while preserving existing comments (suppressed under
C<--dry-run>).

=item C<--check-updates>

Compare remote file trees of repositories already listed in C<--config>
against local files under C<--models-dir>, honoring C<quant_regex>,
C<exclude_regex>, and C<mmproj> rules on C<hf_gguf> and C<sd_flux> entries and
reporting missing, C<0>-byte truncated, or size-mismatched files.

=item C<--models-dir PATH>

Local model weights directory inspected by C<--check-updates> (default:
C<< <--dir>/models >>).

=item C<--dir PATH>

Base SaveTheModels installation directory used to derive C<--models-dir> when
C<--models-dir> is omitted (default: C<~/local-ai> on POSIX,
C<%USERPROFILE%\local-ai> on Windows).

=item C<-h>, C<--help>

Display built-in CLI usage text and exit with status C<0>.

=back

=head1 DESCRIPTION

C<scan_hf_models.pl> is the discovery and catalog-auditing companion to
C<setup_ai.pl> in B<SaveTheModels>. It queries the Hugging Face Hub REST API
via C<curl> without requiring Python, compilers, or GPU toolkits, deduplicates
results against all repositories already referenced in C<ai_config.yaml>
(including auxiliary URLs such as C<model_url>, C<vae_url>, C<clip_l_url>, and
C<t5xxl_url>), and emits ready-to-use YAML catalog blocks.

By default, candidate repositories must declare one of the built-in permissive
Hub license identifiers across C<cardData.license>, top-level C<license>, or
C<license:*> tags:

    mit  apache-2.0  bsd-2-clause  bsd-3-clause  isc  cc0-1.0  cc-by-4.0
    bsl-1.0  zlib  unlicense  wtfpl  cdla-permissive-1.0  cdla-permissive-2.0

All network calls enforce HTTPS-only transport, shell-free subprocess
execution, path-traversal and symlink rejection, terminal control-character
stripping, and strict license-token validation before emitting or appending
YAML.

=head1 DIAGNOSTICS

=over 4

=item C<Run with --help for usage.> (exit status C<2>)

An unknown CLI flag or missing option value was passed to C<GetOptions>.

=item C<ERROR: Provide at least one --author, --search, or --filter (or use --check-updates).> (non-zero exit via C<die>)

No discovery query parameters or C<--check-updates> flag were supplied.

=item C<ERROR: Invalid --kind '...'> (non-zero exit via C<die>)

C<--kind> was set to a value other than C<auto>, C<hf_gguf>, or
C<hf_snapshot>.

=item C<ERROR: --match|--exclude|quant_regex|... regex exceeds 512 characters.> / C<ERROR: Invalid ... regex> (non-zero exit via C<die>)

A CLI or YAML regular expression exceeded the 512-character safety ceiling or
failed Perl regex compilation.

=item C<ERROR: Required tool 'curl' not found in PATH.> (non-zero exit via C<die>)

No native C<curl> binary was found in C<PATH>. Install C<curl> (on Windows,
built-in C<System32\curl.exe> is used automatically; C<.bat>/C<.cmd> shims are
ignored).

=item C<ERROR: HF_TOKEN contains invalid control characters.> (non-zero exit via C<die>)

The C<HF_TOKEN> environment variable contains NUL, CR, or LF characters.

=item C<ERROR: Cannot read '...'> / C<ERROR: '...' root must be a YAML mapping.> (non-zero exit via C<die>)

The configuration file could not be parsed by C<YAML::Tiny> or does not have a
top-level YAML mapping with a list-typed C<models> key.

=item C<ERROR: Cannot safely --append to '...': final top-level YAML key is '...', expected 'models'.> (non-zero exit via C<die>)

C<--append> requires C<models:> to be the final top-level mapping key in
C<ai_config.yaml> so appended list entries attach to the C<models> sequence.
Move C<models:> to the bottom of the YAML file or write to C<--out> instead.

=item C<ERROR: Refusing to write through symlink '...'> / C<ERROR: Refusing symlink component '...'> (non-zero exit via C<die>)

A target output file, config file, or local model path component is a symbolic
link. Replace symlinks with real directories or files, or pass C<--models-dir>
pointing directly to the real storage path.

=item C<WARN: Query failed (...): ...> / C<WARN: Could not inspect ...>

A Hugging Face API request failed after 3 attempts (for example due to HTTP
429 rate limiting or transient network loss). Set C<HF_TOKEN> or increase
C<--timeout> and re-run.

=back

Exit codes: C<0> on success or C<--help>; C<2> on invalid CLI option syntax;
non-zero via C<die> (C<$!> when an OS C<errno> is active, else C<< $? >> 8 >>,
else C<255>) on fatal configuration, validation, filesystem, or prerequisite
errors.

=head1 CONFIGURATION AND ENVIRONMENT

=over 4

=item F<ai_config.yaml>

Central YAML configuration read by C<--config>. C<scan_hf_models.pl> reads
C<defaults.quant_regex> and C<defaults.exclude_regex> during
C<--check-updates>, and reads C<models> to deduplicate known repositories and
model IDs.

=item C<HF_TOKEN>

Optional Hugging Face access token. When set and non-empty, passed strictly to
C<https://huggingface.co> endpoints via a temporary mode-C<0600> C<curl -K>
configuration file so the token is never exposed in process argument tables.

=item C<HOME>, C<USERPROFILE>, C<HOMEDRIVE>, C<HOMEPATH>

Used to resolve the default C<~/local-ai> base directory across POSIX and
Windows when C<--dir> is omitted.

=back

=head1 DEPENDENCIES

=over 4

=item * B<Perl 5> (tested with Perl 5.16+ through 5.40+) and core modules: C<Config>, C<Cwd>, C<Fcntl>, C<File::Basename>, C<File::Path>, C<File::Spec>, C<File::Temp>, C<Getopt::Long>, C<JSON::PP>, C<POSIX>, and C<Time::HiRes>.

=item * B<CPAN module (required):> C<YAML::Tiny>.

=item * B<Windows module (optional):> C<Win32API::File> (used when installed on C<MSWin32> for native C<MoveFileEx> atomic replacement, with automatic pure-Perl backup-swap fallback).

=item * B<External CLI tool (required):> C<curl> with HTTPS support.

=back

=head1 INCOMPATIBILITIES

=over 4

=item * On Windows (C<MSWin32>), C<.bat> and C<.cmd> wrappers for C<curl> are intentionally ignored to prevent C<cmd.exe> metacharacter interpretation of C<&> in query URLs; use a native C<curl.exe> binary.

=item * Symbolic links at output paths, C<--config> under C<--append>, or inside C<< <--models-dir>/<model_id> >> are refused by design.

=item * C<--append> requires C<models:> to be the last top-level section in C<--config>.

=back

=head1 BUGS AND LIMITATIONS

=over 4

=item * Repeating both C<--author> and C<--search> issues one C</api/models> request per C<author x search> pair; export C<HF_TOKEN> on large scans to avoid anonymous Hugging Face rate limits.

=item * Generated C<hf_gguf> entries inherit C<defaults.quant_regex> in C<ai_config.yaml>; add a per-model C<quant_regex> before running C<setup_ai.pl> if you only want a single quantization downloaded from a multi-quant repository.

=item * C<--check-updates> performs a fast remote-tree presence and byte-size comparison rather than reading multi-gigabyte local files for SHA256 hashing; run C<setup_ai.pl --verify-only> for full cryptographic verification against Hugging Face C<lfs.oid> digests.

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

