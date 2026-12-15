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
use File::Basename qw(dirname);
use File::Path     qw(make_path);
use File::Spec;
use Getopt::Long qw(GetOptions);
use JSON::PP     qw(decode_json);
use Time::HiRes  qw(time sleep);
use YAML::Tiny;

my $IS_WIN = ( $^O eq 'MSWin32' ) ? 1 : 0;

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
    my (@cmd) = @_;
    return undef unless has_tool( $cmd[0] );
    my ( $out, $ok, $rc ) = ( undef, 0, -1 );
    if ( open my $fh, '-|', @cmd ) {
        local $/;
        $out = <$fh>;
        $ok  = close($fh);
        $rc  = $?;
    }
    $? = $rc;
    return $ok ? $out : undef;
}

# ==============================================================================
# DEFAULT PERMISSIVE LICENSE ALLOWLIST (lowercase Hub license identifiers)
# ==============================================================================
my %DEFAULT_PERMISSIVE = map { $_ => 1 } qw(
  mit             apache-2.0      bsd-2-clause    bsd-3-clause
  isc             cc0-1.0         cc-by-4.0       bsl-1.0
  zlib            unlicense       wtfpl
  cdla-permissive-1.0             cdla-permissive-2.0
);

# ==============================================================================
# CLI OPTIONS
# ==============================================================================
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

die
"ERROR: Provide at least one --author, --search, or --filter (or use --check-updates).\n"
  unless @authors || @searches || @filters || $check_updates;

die
"ERROR: Invalid --kind '$kind_default' (expected auto, hf_gguf, or hf_snapshot).\n"
  unless $kind_default =~ /^(?:auto|hf_gguf|hf_snapshot)$/;

$limit   = 1 if $limit < 1;
$timeout = 5 if $timeout < 5;

sub compile_re {
    my ( $flag, $pat ) = @_;
    return undef unless length $pat;
    my $qr = eval { qr/$pat/ }
      or die "ERROR: Invalid $flag regex '$pat': $@";
    return $qr;
}

my $match_qr   = compile_re( '--match',   $match_re );
my $exclude_qr = compile_re( '--exclude', $exclude_re );

$config_file = File::Spec->canonpath($config_file);
$out_yaml    = File::Spec->canonpath($out_yaml) if length $out_yaml;
$base_dir    = File::Spec->canonpath($base_dir);
$models_dir  = File::Spec->canonpath( $models_dir
      || File::Spec->catdir( $base_dir, 'models' ) );

has_tool('curl')
  or die "ERROR: Required tool 'curl' not found in PATH.\n";

my %allowed_licenses =
  length($licenses_opt)
  ? ( map { lc($_) => 1 } grep { length } split /\s*,\s*/, $licenses_opt )
  : %DEFAULT_PERMISSIVE;
$allowed_licenses{ lc($_) } = 1 for grep { length } @extra_licenses;

# ==============================================================================
# HELPERS
# ==============================================================================
sub file_size {
    my ($p) = @_;
    return ( defined($p) && -f $p ) ? ( -s _ // 0 ) : undef;
}

sub rel_to_local {
    my ( $base, $rel ) = @_;
    return File::Spec->catfile( $base, grep { length } split m{[\\/]}, $rel );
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

sub url_encode {
    my $str = $_[0] // '';
    $str =~ s/([^A-Za-z0-9\-_.~:])/sprintf('%%%02X', ord($1))/ge;
    return $str;
}

sub hf_auth_args {
    return $ENV{HF_TOKEN}
      ? ( '-H', "Authorization: Bearer $ENV{HF_TOKEN}" )
      : ();
}

sub fetch_json {
    my ($url)    = @_;
    my $conn_to  = $timeout < 30 ? $timeout : 30;
    my $last_err = '';
    for my $attempt ( 1 .. 3 ) {
        my $raw = capture_cmd( 'curl', '-fsSL', '--connect-timeout', $conn_to,
            '--max-time', $timeout, hf_auth_args(), $url );
        if ( defined $raw && length $raw ) {
            my $parsed = eval { decode_json($raw) };
            return $parsed unless $@;
            chomp( $last_err = $@ );
        }
        else {
            $last_err = "curl exit " . ( $? >> 8 );
        }
        sleep($attempt) if $attempt < 3;
    }
    die "curl/JSON request failed for $url ($last_err)\n";
}

sub normalize_license {
    my ($raw) = @_;
    return '' unless defined $raw && !ref($raw);
    my $lic = lc($raw);
    $lic =~ s/^\s+|\s+$//g;
    $lic =~ s/^license://;
    return $lic;
}

sub extract_license {
    my ($item) = @_;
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
    my $top = normalize_license( $item->{license} );
    return $top if length $top;
    if ( ref( $item->{tags} ) eq 'ARRAY' ) {
        for my $t ( @{ $item->{tags} } ) {
            return normalize_license($t)
              if defined $t && !ref($t) && $t =~ /^license:/i;
        }
    }
    return 'none';
}

sub fetch_repo_files {
    my ($repo) = @_;
    my $url =
      "https://huggingface.co/api/models/$repo/tree/main?recursive=true";
    my $tree = fetch_json($url);
    die "unexpected JSON response\n" unless ref($tree) eq 'ARRAY';
    return [
        map {
            my $lfs = ref( $_->{lfs} ) eq 'HASH' ? $_->{lfs} : {};
            {
                path   => $_->{path}   // '',
                size   => $lfs->{size} // $_->{size},
                sha256 => lc( $lfs->{oid} // '' ),
            }
        } grep { ( $_->{type} // '' ) eq 'file' } @$tree
    ];
}

sub inspect_repo_tree {
    my ($repo) = @_;
    my $files = eval { fetch_repo_files($repo) } or return ( 0, 0, 0 );
    my ( $has_gguf, $bytes ) = ( 0, 0 );
    for my $f (@$files) {
        $has_gguf = 1 if $f->{path} =~ /\.gguf$/i;
        $bytes += $f->{size} // 0;
    }
    return ( $has_gguf, scalar(@$files), $bytes );
}

sub infer_kind_fast {
    my ( $repo, $item ) = @_;
    return 'hf_gguf' if $repo =~ /gguf/i;
    return 'hf_gguf'
      if ref( $item->{tags} ) eq 'ARRAY'
      && grep { defined $_ && lc($_) eq 'gguf' } @{ $item->{tags} };
    return 'hf_snapshot';
}

sub make_id {
    my $id = lc( $_[0] // '' );
    $id =~ s{^[^/]+/}{};
    $id =~ s{[^a-z0-9._-]+}{-}g;
    $id =~ s{^-+|-+$}{}g;
    return $id;
}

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
    return qq{"$v"};
}

# ==============================================================================
# LOAD EXISTING CONFIG
# ==============================================================================
my $yaml_doc = YAML::Tiny->read($config_file)
  or die "ERROR: Cannot read '$config_file': " . YAML::Tiny->errstr . "\n";
my $cfg             = $yaml_doc->[0]   || {};
my $defaults        = $cfg->{defaults} || {};
my @existing_models = @{ $cfg->{models} || [] };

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

# ==============================================================================
# BUILD SEARCH QUERIES & SCAN HUGGING FACE
# ==============================================================================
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

for my $q_url (@queries) {
    print "==> Querying: $q_url\n";
    my $rows = eval { fetch_json($q_url) };
    if ( my $err = $@ || ( ref($rows) ne 'ARRAY' ? 'unexpected JSON' : '' ) ) {
        chomp $err;
        warn "WARN: Query failed ($q_url): $err\n";
        next;
    }

    for my $item (@$rows) {
        my $repo = $item->{id} // '';
        next unless $repo =~ m{^[^/]+/[^/]+$};
        my $lc_repo = lc($repo);

        if ( $known_repos{$lc_repo} ) {
            $stats{known}++ unless $seen_candidates{$lc_repo};
            next;
        }
        next if $seen_candidates{$lc_repo}++;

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

        my ( $has_gguf, $file_count, $tree_bytes ) =
          ( $inspect_files || ( $kind_default eq 'auto' && !$dry_run ) )
          ? inspect_repo_tree($repo)
          : ( 0, 0, 0 );

        my $kind =
          ( $kind_default ne 'auto' )
          ? $kind_default
          : ( $inspect_files || !$dry_run )
          ? ( $has_gguf ? 'hf_gguf' : 'hf_snapshot' )
          : infer_kind_fast( $repo, $item );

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
        printf "    [NEW %-11s] %-40s (lic: %-12s mod: %s)%s\n",
          $kind, $repo, $lic, ( $item->{lastModified} // 'unknown' ), $sz_str;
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

# ==============================================================================
# FORMAT & WRITE NEW YAML ENTRIES (SKIPPED IN --dry-run)
# ==============================================================================
if (@new_entries) {
    my $yaml_snippet = '';
    for my $e (@new_entries) {
        $yaml_snippet .= "  # license: $e->{license}\n"
          if defined $e->{license} && length $e->{license};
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
            my $out_dir = dirname($out_yaml);
            make_path($out_dir)
              if length($out_dir) && $out_dir ne '.' && !-d $out_dir;
            my $tmp = sprintf( '%s.tmp.%d.%d',
                $out_yaml, $$, int( time() * 1_000_000 ) );
            open my $ofh, '>:raw', $tmp
              or die "ERROR: Cannot write '$tmp': $!\n";
            print $ofh "models:\n" . $yaml_snippet;
            if ( !close($ofh) || !atomic_replace( $tmp, $out_yaml ) ) {
                unlink $tmp;
                die "ERROR: Cannot finalize '$out_yaml': $!\n";
            }
            print "==> Wrote candidate YAML to $out_yaml\n";
        }

        if ($append_config) {
            my $csz     = file_size($config_file) || 0;
            my $last_ch = "\n";
            if ( $csz > 0 && open my $rfh, '<:raw', $config_file ) {
                seek( $rfh, $csz - 1, 0 );
                read( $rfh, $last_ch, 1 );
                close $rfh;
            }
            open my $afh, '>>:raw', $config_file
              or die "ERROR: Cannot append to '$config_file': $!\n";
            print $afh ( $last_ch ne "\n" ? "\n\n" : "\n" )
              . "# Added by scan_hf_models.pl (permissive licenses)\n"
              . $yaml_snippet;
            close $afh or die "ERROR: Failed closing '$config_file': $!\n";
            print "==> Appended "
              . scalar(@new_entries)
              . " model(s) to $config_file\n";
        }
    }
}

# ==============================================================================
# OPTIONAL: CHECK EXISTING MODELS FOR REMOTE CHANGES
# ==============================================================================
if ($check_updates) {
    print "\n==> Checking existing models for remote tree changes...\n";
    for my $m (@existing_models) {
        next unless defined $m->{repo} && length $m->{repo};
        my $files = eval { fetch_repo_files( $m->{repo} ) };
        if ( my $err = $@ ) {
            chomp $err;
            warn "WARN: Could not inspect $m->{repo}: $err\n";
            next;
        }

        my $kind = $m->{kind}        // '';
        my $q_re = $m->{quant_regex} // $defaults->{quant_regex}
          // '(?i)\.gguf$';
        my $ex_re = $m->{exclude_regex} // $defaults->{exclude_regex} // '';
        my $mm_re = $m->{mmproj} // '';
        my $m_dir =
          File::Spec->catdir( $models_dir, $m->{id} // make_id( $m->{repo} ) );

        my @changed;
        for my $f (@$files) {
            my $rel = $f->{path};
            if ( $kind eq 'hf_gguf' || $kind eq 'sd_flux' ) {
                my $is_q =
                     $rel =~ /$q_re/
                  && $rel !~ /mmproj/i
                  && ( !length($ex_re) || $rel !~ /$ex_re/ );
                my $is_mm = length($mm_re) && $rel =~ /$mm_re/;
                next unless $is_q || $is_mm;
            }

            my $local_sz = file_size( rel_to_local( $m_dir, $rel ) );
            if ( !defined $local_sz ) {
                push @changed, "$rel (not downloaded locally)";
            }
            elsif ( defined $f->{size} && $local_sz != $f->{size} ) {
                push @changed,
                  "$rel (size differs: local=$local_sz remote=$f->{size})";
            }
        }
        if (@changed) {
            print "  [UPDATE] $m->{id} ($m->{repo}):\n";
            print "    - $_\n" for @changed;
        }
    }
}
