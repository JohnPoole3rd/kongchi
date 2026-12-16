#!/usr/bin/perl
# Structural JS sanity harness (console remediation, run_3f4c899b lane 2).
#
# Token-balance check for parens/brackets/braces. Skips: line/block comments,
# '...'/"..." strings, `...` templates (incl. nested ${...} substitutions),
# and /regex/ literals (with char-class + escape handling). Frames: ')' ']'
# '}' grouping; 'T' = template substitution.
#
# This is NOT a full JS parser — it catches structural corruption only
# (unbalanced tokens introduced by edits). The sandbox seccomp profile blocks
# node/cargo (per run plan), so this perl substitute stands in for
# `node --check`; record exact command+output next to any claim of validity.
#
# Usage: perl js_balance.pl FILE.js   (exit 0 = balanced, 1 = corrupted)
use strict; use warnings;
my $file = shift or die "usage: $0 file\n";
open(my $fh, '<', $file) or die "open $file: $!";
local $/; my $src = <$fh>; close $fh;
my @stack; my $line = 1; my $state = 'code';
my $i = 0; my $n = length($src);
sub fail_at {
  my ($msg) = @_;
  my $start = $i > 160 ? $i - 160 : 0;
  my $ctx = substr($src, $start, 200);
  $ctx =~ s/\n/\\n/g;
  print STDERR "FAIL line $line state=$state stack= [@stack]\nctx: ...$ctx\n$msg\n";
  exit 1;
}
sub prev_char {   # last non-space char of $src before position $i
  my $j = $i - 1;
  $j-- while $j >= 0 && substr($src, $j, 1) =~ /\s/;
  return $j >= 0 ? substr($src, $j, 1) : '';
}
while ($i < $n) {
  my $c = substr($src, $i, 1);
  my $two = substr($src, $i, 2);
  $line++ if $c eq "\n";
  if ($state eq 'code') {
    if ($c eq "\n" || $c eq ' ' || $c eq "\t" || $c eq "\r") { $i++; next; }
    if ($two eq '//') { $state = 'lc'; $i += 2; next; }
    if ($two eq '/*') { $state = 'bc'; $i += 2; next; }
    if ($c eq "'") { $state = 'sq'; $i++; next; }
    if ($c eq '"') { $state = 'dq'; $i++; next; }
    if ($c eq '`') { $state = 'tpl'; $i++; next; }
    if ($c eq '/') {
      # regex vs division: after identifier/number/)/]/}/} => division,
      # unless the trailing word is a keyword that permits a regex.
      my $p = prev_char();
      my $is_div = $p =~ /[A-Za-z0-9_$)\]}]/;
      if ($is_div) {
        my $tail = substr($src, 0, $i);
        $tail =~ /([A-Za-z0-9_]+)\s*$/;
        my $word = defined $1 ? $1 : '';
        $is_div = 1 unless $word =~ /^(?:return|typeof|case|in|of|new|delete|void|instanceof|do|else|yield|await)$/;
      }
      if ($is_div) { $i++; next; }
      $state = 'regex'; $i++; next;
    }
    if ($c eq '(') { push @stack, ')'; $i++; next; }
    if ($c eq '[') { push @stack, ']'; $i++; next; }
    if ($c eq '{') { push @stack, '}'; $i++; next; }
    if ($c eq ')') {
      my $top = pop @stack;
      fail_at("unexpected ')'") unless defined $top && $top eq ')';
      $i++; next;
    }
    if ($c eq ']') {
      my $top = pop @stack;
      fail_at("unexpected ']'") unless defined $top && $top eq ']';
      $i++; next;
    }
    if ($c eq '}') {
      my $top = pop @stack;
      if (defined $top && $top eq 'T') { $state = 'tpl'; $i++; next; }
      fail_at("unexpected '}'") unless defined $top && $top eq '}';
      $i++; next;
    }
    $i++; next;
  }
  if ($state eq 'lc') { if ($c eq "\n") { $state = 'code'; } $i++; next; }
  if ($state eq 'bc') { if ($two eq '*/') { $state = 'code'; $i += 2; next; } $i++; next; }
  if ($state eq 'sq' || $state eq 'dq') {
    my $q = $state eq 'sq' ? "'" : '"';
    if ($c eq "\\") { $i += 2; next; }
    if ($c eq $q) { $state = 'code'; }
    $i++; next;
  }
  if ($state eq 'tpl') {
    if ($c eq "\\") { $i += 2; next; }
    if ($c eq '`') { $state = 'code'; $i++; next; }
    if ($two eq '${') { push @stack, 'T'; $state = 'code'; $i += 2; next; }
    $i++; next;
  }
  if ($state eq 'regex') {
    if ($c eq "\\") { $i += 2; next; }
    if ($c eq '[') {
      # char class: consume until unescaped ']'
      $i++;
      while ($i < $n) {
        my $rc = substr($src, $i, 1);
        if ($rc eq "\\") { $i += 2; next; }
        $i++;
        last if $rc eq ']';
      }
      next;
    }
    if ($c eq '/') {
      $state = 'code'; $i++;
      $i++ while $i < $n && substr($src, $i, 1) =~ /[a-z]/;  # flags
      next;
    }
    $i++; next;
  }
}
if (@stack) {
  my $start = $i > 160 ? $i - 160 : 0;
  my $ctx = substr($src, $start, 200);
  $ctx =~ s/\n/\\n/g;
  print STDERR "FAIL unclosed frames [@stack] at EOF\nctx: ...$ctx\n";
  exit 1;
}
print "$file: token balance OK (last line $line)\n";
