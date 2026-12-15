#!/usr/bin/env perl
# Lane C fast independent check (run_2b31f0999c554c87aaff55cd27ae5d5a).
#
# Complements verify-p256.pl (slow limb-structure port): this script uses
# straightforward Math::BigInt only, and checks the properties that matter
# for the audit, independent of the repo's internal structure:
#
#   1. Constants: the P-256 / ES256 literals in push.rs (extracted at run
#      time) must equal the SEC 2 values typed in independently below.
#   2. prime() bit construction: bits 0..95 | 192 | 224..255 must equal the
#      documented P-256 prime hex literal, and the test must assert it.
#   3. Generator on curve: y^2 = x^3 - 3x + b (mod p).
#   4. KAT: the repo test's expected (r, s) for scalar 0x11*32, nonce
#      0x22*32, digest 0xab*32 (literals extracted from push.rs) must equal
#      a fresh independent ECDSA computation from the spec equations, with
#      low-S normalization and curve-membership sanity on R = kG.
#   5. Verification equation with random d and nonce:
#      r == x(u1*G + u2*Q) mod n, and 2s <= n (low-S canonicality).
#
# Field arithmetic is mod P; scalar (order) arithmetic is mod N. Inverse is
# extended Euclidean with the standard (old_s, s) = (1, 0) seed.
#
# Run: perl docs/security/2026-12-15/crypto-push/verify-es256-fast.pl
use strict;
use warnings;
use Math::BigInt;

my $SRC = "crates/kongchi/src/commands/daemon/push.rs";
open my $fh, "<", $SRC or die "cannot read $SRC: $!";
my $src = do { local $/; <$fh> };
close $fh;

my $failures = 0;
sub check {
    my ($name, $ok, $detail) = @_;
    $detail //= "";
    printf "%s  %s%s\n", $ok ? "PASS" : "FAIL", $name,
        $detail ne "" ? " — $detail" : "";
    $failures++ unless $ok;
}

# --- SEC 2 values, typed independently (not scraped from the repo) -------
my $P_SEC2 = "ffffffff" . "00000001" . "00000000" . "00000000" . "00000000"
           . "ffffffff" . "ffffffff" . "ffffffff";
my $N_SEC2 = "ffffffff" . "00000000" . "ffffffff" . "ffffffff"
           . "bce6faad" . "a7179e84" . "f3b9cac2" . "fc632551";
my $GX_SEC2 = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
my $GY_SEC2 = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
my $B_SEC2  = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";

# --- scrape the repo literals --------------------------------------------
sub scrape {
    my ($var) = @_;
    if ($src =~ /\Q$var\E\s*:\s*&str\s*=\s*"([0-9a-fA-F]+)"/) {
        return lc $1;
    }
    return undef;
}
my $repo_n_hex  = scrape("N_HEX");
my $repo_gx_hex = scrape("GX_HEX");
my $repo_gy_hex = scrape("GY_HEX");
my $repo_b_hex  = scrape("B_HEX");

my $P  = Math::BigInt->from_hex($P_SEC2);
my $N  = Math::BigInt->from_hex($N_SEC2);
my $GX = Math::BigInt->from_hex($GX_SEC2);
my $GY = Math::BigInt->from_hex($GY_SEC2);
my $B  = Math::BigInt->from_hex($B_SEC2);

# 1. Constants match SEC 2
check("repo N_HEX == SEC 2 order n",
    (defined $repo_n_hex && $repo_n_hex eq $N_SEC2) ? 1 : 0,
    defined $repo_n_hex ? $repo_n_hex : "not found");
check("repo GX_HEX == SEC 2 Gx",
    (defined $repo_gx_hex && $repo_gx_hex eq $GX_SEC2) ? 1 : 0,
    defined $repo_gx_hex ? $repo_gx_hex : "not found");
check("repo GY_HEX == SEC 2 Gy",
    (defined $repo_gy_hex && $repo_gy_hex eq $GY_SEC2) ? 1 : 0,
    defined $repo_gy_hex ? $repo_gy_hex : "not found");
check("repo B_HEX == SEC 2 b",
    (defined $repo_b_hex && $repo_b_hex eq $B_SEC2) ? 1 : 0,
    defined $repo_b_hex ? $repo_b_hex : "not found");

# 2. prime() bit construction (bits 0..95, 192, 224..255) == canonical p,
#    and the tests::p256_known_answers literal asserts exactly that.
my $P_bits = Math::BigInt->bzero;
for my $bit (0..95, 192, 224..255) {
    $P_bits->badd(Math::BigInt->new(2)->bpow($bit));
}
check("prime() bit construction == SEC 2 p",
    $P_bits->bcmp($P) == 0 ? 1 : 0);
my @sixtyfours = ($src =~ /"([0-9a-f]{64})"/g);
my $p_literal_ok = grep { lc($_) eq $P_SEC2 } @sixtyfours;
check("a 64-hex literal in push.rs == SEC 2 p",
    $p_literal_ok ? 1 : 0,
    "found " . scalar(@sixtyfours) . " 64-hex literals");
my ($test_p) = $src =~ /to_hex_be\(&p\),\s*"([0-9a-f]{64})"/;
check("tests::p256_known_answers asserts SEC 2 p for prime()",
    (defined $test_p && lc($test_p) eq $P_SEC2) ? 1 : 0,
    defined $test_p ? $test_p : "pattern not found");

# --- field arithmetic (mod P) ---------------------------------------------
sub r_mul { my ($a, $b) = @_; $a->copy->bmul($b)->bmod($P) }
sub r_add { my ($a, $b) = @_; $a->copy->badd($b)->bmod($P) }
sub r_sub { my ($a, $b) = @_; $a->copy->bsub($b)->badd($P)->bmod($P) }

# 3. Generator on curve
my $lhs = r_mul($GY, $GY);
my $x3  = r_mul(r_mul($GX, $GX), $GX);
my $rhs = r_sub(r_add($x3, $B), r_mul(Math::BigInt->new(3), $GX));
check("generator satisfies curve equation",
    $lhs->bcmp($rhs) == 0 ? 1 : 0);

# --- ECDSA reference (spec equations, straightforward BigInt) -------------
# Scalar arithmetic is mod N (group order), field arithmetic mod P.
sub n_mul { my ($a, $b) = @_; $a->copy->bmul($b)->bmod($N) }
sub n_add { my ($a, $b) = @_; $a->copy->badd($b)->bmod($N) }
sub n_sub { my ($a, $b) = @_; $a->copy->bsub($b)->badd($N)->bmod($N) }

sub r_invmod {
    my ($a, $m) = @_;
    my $old_r = $a->copy->bmod($m);
    my $r     = $m->copy;
    my $old_s = Math::BigInt->bone;    # coefficient seed for the input
    my $s     = Math::BigInt->bzero;
    while ($r->bcmp(Math::BigInt->bzero) > 0) {
        my ($q, $new_r) = $old_r->copy->bdiv($r);
        ($old_r, $r) = ($r, $new_r);
        my $new_s = $old_s->copy->bsub($q->bmul($s));
        ($old_s, $s) = ($s, $new_s);
    }
    die "inverse does not exist" unless $old_r->bcmp(Math::BigInt->bone) == 0;
    return $old_s->bmod($m);
}
sub r_on_curve {
    my ($pt) = @_;
    my $l = r_mul($pt->{y}, $pt->{y});
    my $x = r_mul(r_mul($pt->{x}, $pt->{x}), $pt->{x});
    my $rr = r_sub(r_add($x, $B), r_mul(Math::BigInt->new(3), $pt->{x}));
    return $l->bcmp($rr) == 0;
}
sub r_point_double {
    my ($pt) = @_;
    my $three = Math::BigInt->new(3);
    my $x2 = r_mul($pt->{x}, $pt->{x});
    my $lambda = r_mul(r_sub(r_mul($three, $x2), $three),
                       r_invmod(r_add($pt->{y}, $pt->{y}), $P));
    my $x3 = r_sub(r_mul($lambda, $lambda), r_add($pt->{x}, $pt->{x}));
    my $y3 = r_sub(r_mul($lambda, r_sub($pt->{x}, $x3)), $pt->{y});
    return { x => $x3, y => $y3 };
}
sub r_point_add {
    my ($a, $b) = @_;
    return $b if !defined $a;
    return $a if !defined $b;
    return r_point_double($a)
        if $a->{x}->bcmp($b->{x}) == 0 && $a->{y}->bcmp($b->{y}) == 0;
    return undef if $a->{x}->bcmp($b->{x}) == 0;    # P + (-P)
    my $lambda = r_mul(r_sub($b->{y}, $a->{y}),
                       r_invmod(r_sub($b->{x}, $a->{x}), $P));
    my $x3 = r_sub(r_sub(r_mul($lambda, $lambda), $a->{x}), $b->{x});
    my $y3 = r_sub(r_mul($lambda, r_sub($a->{x}, $x3)), $a->{y});
    return { x => $x3, y => $y3 };
}
sub r_scalar_mul {
    my ($k, $g) = @_;
    my $result;
    for (my $bit = 255; $bit >= 0; $bit--) {
        $result = r_point_double($result) if defined $result;
        my $b = $k->copy->brsft($bit)->band(1);
        $result = r_point_add($result, $g) if $b->bcmp(Math::BigInt->bzero) > 0;
    }
    return $result;
}
# es256 sign with explicit scalar/nonce (spec: R=kG, r=R.x mod n,
# s=k^-1(z + r*d) mod n, low-S normalization). Inputs already reduced.
sub ecdsa_sign {
    my ($d, $k, $z) = @_;
    my $R = r_scalar_mul($k, { x => $GX->copy, y => $GY->copy });
    die "point at infinity" unless defined $R;
    die "R not on curve" unless r_on_curve($R);
    my $r = $R->{x}->copy->bmod($N);
    my $s = n_mul(r_invmod($k, $N), n_add($z, n_mul($r, $d)));
    my $half = $N->copy->brsft(1);
    $s = n_sub($N, $s) if $s->bcmp($half) > 0;    # low-S
    return ($r, $s);
}
sub hex32 {
    my $h = $_[0]->copy->to_hex;
    return length($h) >= 64 ? lc(substr($h, -64))
                            : "0" x (64 - length($h)) . lc($h);
}

# 4. KAT: the repo test's expected (r, s) literals, extracted from push.rs,
#    must equal the independent computation for the stated inputs.
my ($kat_r, $kat_s) = ecdsa_sign(
    Math::BigInt->from_hex("11" x 32)->bmod($N),
    Math::BigInt->from_hex("22" x 32)->bmod($N),
    Math::BigInt->from_hex("ab" x 32)->bmod($N),
);
my $kat_r_hex = hex32($kat_r);
my $kat_s_hex = hex32($kat_s);
my ($repo_kat_r) = $src =~ /to_hex_be\(&from_bytes_be\(&r\)\),\s*"([0-9a-f]{64})"/;
my ($repo_kat_s) = $src =~ /to_hex_be\(&from_bytes_be\(&s\)\),\s*"([0-9a-f]{64})"/;
check("KAT r: repo test literal == independent ECDSA(d=0x11*32, k=0x22*32, z=0xab*32)",
    (defined $repo_kat_r && lc($repo_kat_r) eq $kat_r_hex) ? 1 : 0,
    "repo " . (defined $repo_kat_r ? $repo_kat_r : "not found")
      . " vs computed $kat_r_hex");
check("KAT s: repo test literal == independent ECDSA(d=0x11*32, k=0x22*32, z=0xab*32) low-S",
    (defined $repo_kat_s && lc($repo_kat_s) eq $kat_s_hex) ? 1 : 0,
    "repo " . (defined $repo_kat_s ? $repo_kat_s : "not found")
      . " vs computed $kat_s_hex");

# 5. Verification equation, random d/nonce: sign with the spec equations,
#    verify with x(u1*G + u2*Q) == r mod n; low-S canonicality.
{
    my $d = Math::BigInt->from_hex("0x" . ("9" x 62 . "c1"))->bmod($N);
    my $k = Math::BigInt->from_hex("0x" . ("4" x 62 . "d2"))->bmod($N);
    my $z = Math::BigInt->from_hex("0x" . ("7" x 62 . "e3"))->bmod($N);
    my $Q = r_scalar_mul($d, { x => $GX->copy, y => $GY->copy });
    my $q_on = defined $Q && r_on_curve($Q);
    my ($r, $s) = ecdsa_sign($d, $k, $z);
    my $w  = r_invmod($s, $N);
    my $u1 = n_mul($z, $w);
    my $u2 = n_mul($r, $w);
    my $sum = r_point_add(r_scalar_mul($u1, { x => $GX->copy, y => $GY->copy }),
                          r_scalar_mul($u2, $Q));
    my $verify_ok = defined $sum
        && hex32($sum->{x}->copy->bmod($N)) eq hex32($r);
    check("Q = d*G on curve", $q_on ? 1 : 0);
    check("verification equation r == x(u1*G + u2*Q) mod n",
        $verify_ok ? 1 : 0);
    check("low-S canonicality (2s <= n)",
        Math::BigInt->new(2)->bmul($s)->bcmp($N) <= 0 ? 1 : 0);
}

print "\n", $failures == 0 ? "ALL CHECKS PASSED" : "$failures CHECK(S) FAILED", "\n";
exit($failures == 0 ? 0 : 1);