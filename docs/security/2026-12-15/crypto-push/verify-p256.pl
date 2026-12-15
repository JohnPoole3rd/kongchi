#!/usr/bin/env perl
# Lane C verification harness (run_2b31f0999c554c87aaff55cd27ae5d5a).
#
# Cross-checks the hand-rolled P-256 / ES256 logic in
# crates/kongchi/src/commands/daemon/push.rs. Node script mode is blocked by
# the sandbox seccomp filter (uv_thread_create denied) and cargo/rustc panic
# under seccomp too, so this harness runs under perl + Math::BigInt:
#
#   suite "field": limb encoding round-trip, SEC 2 constants, generator on
#     curve, field-op fuzz (ported limb structure vs straightforward
#     reference, incl. boundary values), Fermat inv_mod (pow_mod) check.
#   suite "sign":  fixed-nonce KAT from push.rs
#     tests::p256_known_answers (scalar 0x11*32, nonce 0x22*32,
#     digest 0xab*32) and the ECDSA verification equation
#     r == x(u1*G + u2*Q) mod n with the ported signer.
#
# Run: perl docs/security/2026-12-15/crypto-push/verify-p256.pl [field|sign|all]
use strict;
use warnings;
use Math::BigInt;

my $SUITE = $ARGV[0] // "all";
die "usage: $0 [field|sign|all]\n" unless $SUITE =~ /^(field|sign|all)$/;

my $MASK64 = Math::BigInt->from_hex("ffffffffffffffff");    # 2^64 - 1

my $failures = 0;
sub check {
    my ($name, $ok, $detail) = @_;
    $detail //= "";
    printf "%s  %s%s\n", $ok ? "PASS" : "FAIL", $name, $detail ne "" ? " — $detail" : "";
    $failures++ unless $ok;
}

# ------------------------------------------------------------ constants
my $P_HEX = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
my $N_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
my $GX    = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
my $GY    = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
my $B_HEX = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";

my $P   = Math::BigInt->from_hex($P_HEX);
my $N   = Math::BigInt->from_hex($N_HEX);
my $GXb = Math::BigInt->from_hex($GX);
my $GYb = Math::BigInt->from_hex($GY);
my $Bb  = Math::BigInt->from_hex($B_HEX);
# Generator in both representations: limbs for the ported arithmetic,
# scalars for the reference arithmetic.
my $G_PORT = { x => limbs_from_hex32($GX), y => limbs_from_hex32($GY) };
my $G_REF  = { x => $GXb->copy, y => $GYb->copy };

sub big { Math::BigInt->new($_[0]) }
sub zero { Math::BigInt->bzero }

# 64-hex-digit string <-> 4 limb array (little-endian limb order),
# mirroring from_bytes_be / to_bytes_be in push.rs.
sub limbs_from_hex32 {
    my ($hex) = @_;
    die "need 64 hex digits, got " . length($hex) unless length($hex) == 64;
    my @out;
    for my $i (0..3) {
        $out[$i] = Math::BigInt->from_hex(substr($hex, 48 - 16 * $i, 16));
    }
    return \@out;
}
sub limbs_to_hex32 {
    my ($limbs) = @_;
    my $hex = "";
    for my $i (0..3) {
        my $chunk = $limbs->[3 - $i]->copy->to_hex;    # most-significant limb first
        $chunk = "0" x (16 - length($chunk)) . $chunk if length($chunk) < 16;
        $hex .= $chunk;
    }
    return $hex;
}
sub hexpad {    # BigInt -> 64-hex-digit string
    my $h = $_[0]->copy->to_hex;
    return length($h) >= 64 ? lc(substr($h, -64)) : "0" x (64 - length($h)) . lc($h);
}

# ------------------------------- ported Rust algorithm (structure kept)
# Limbs/values are Math::BigInt; carry/borrow chains, the 5-limb wide add,
# the 8-limb wide schoolbook product, and the bit-by-bit remainder mirror
# push.rs exactly.

# Fold 4 limbs back into a single value (for inv_mod, which takes scalars).
sub p_limbs_to_value {
    my ($limbs) = @_;
    my $v = zero->copy;
    my $base = Math::BigInt->new(2)->bpow(64);
    for my $i (reverse 0..3) {
        $v->bmul($base)->badd($limbs->[$i]);
    }
    return $v;
}

# Inverse of p_limbs_to_value: fold a BigInt value back into 4 limbs
# (limb 0 = least significant, matching the p_* limb convention).
sub p_value_to_limbs {
    my ($v) = @_;
    my @out;
    my $base = Math::BigInt->new(2)->bpow(64);
    my $rest = $v->copy;
    for my $i (0..3) {
        push @out, $rest->copy->bmod($base);
        $rest = $rest->copy->bdiv($base);
    }
    return \@out;
}

# Limb-wise compare: 4 limbs >= m ? (mirrors Rust cmp(...) != Ordering::Less)
sub p_ge {
    my ($limbs, $m) = @_;
    for my $i (reverse 0..3) {
        my $c = $limbs->[$i]->bcmp($m->[$i]);
        return 1 if $c > 0;
        return 0 if $c < 0;
    }
    return 1;
}

sub p_sub5_by4 {    # in-place 5-limb minus 4-limb, borrow chain
    my ($v, $m) = @_;
    my $borrow = zero;
    for my $i (0..4) {
        my $sub = $i < 4 ? $m->[$i] : zero;
        my $d1 = $v->[$i]->copy->bsub($sub);
        my $b1 = $d1->bcmp(zero) < 0;
        $d1->badd($MASK64)->binc if $b1;    # += 2^64 - 1 + 1
        my $d = $d1->copy->bsub($borrow);
        my $b2 = $d->bcmp(zero) < 0;
        $d->badd($MASK64)->binc if $b2;
        $v->[$i] = $d;
        $borrow = big($b1 ? 1 : 0) + big($b2 ? 1 : 0);
    }
}

sub p_add_mod {    # (a + b) mod m; one conditional reduction
    my ($a, $b, $m) = @_;
    my @out;
    my $carry = zero;
    for my $i (0..3) {
        my $sum = $a->[$i]->copy->badd($b->[$i])->badd($carry);
        $out[$i] = $sum->copy->band($MASK64);
        $carry   = $sum->copy->brsft(64);
    }
    push @out, $carry;    # 5th limb
    if ($out[4]->bcmp(zero) != 0 || p_ge(\@out, $m)) {
        p_sub5_by4(\@out, $m);
    }
    return [ @out[0..3] ];
}

sub p_sub_mod {    # (a - b) mod m; borrow chain + wrap
    my ($a, $b, $m) = @_;
    my @out;
    my $borrow = zero;
    for my $i (0..3) {
        my $d1 = $a->[$i]->copy->bsub($b->[$i]);
        my $b1 = $d1->bcmp(zero) < 0;
        $d1->badd($MASK64)->binc if $b1;
        my $d = $d1->copy->bsub($borrow);
        my $b2 = $d->bcmp(zero) < 0;
        $d->badd($MASK64)->binc if $b2;
        $out[$i] = $d;
        $borrow = big($b1 ? 1 : 0) + big($b2 ? 1 : 0);
    }
    if ($borrow->bcmp(zero) > 0) {
        # a < b: wrap by adding m (final carry limb dropped, mirrors Rust)
        my @wrapped;
        my $carry = zero;
        for my $i (0..3) {
            my $sum = $out[$i]->copy->badd($m->[$i])->badd($carry);
            $wrapped[$i] = $sum->copy->band($MASK64);
            $carry       = $sum->copy->brsft(64);
        }
        return \@wrapped;
    }
    return \@out;
}

sub p_rem_wide {    # bit-by-bit long division; rem < 2m invariant
    my ($wide, $m) = @_;    # wide: 8 limbs; m: 4 limbs
    my @rem = (zero, zero, zero, zero, zero);
    for (my $bit = 511; $bit >= 0; $bit--) {
        my $carry = zero;
        for my $i (0..4) {
            my $next = $rem[$i]->copy->brsft(63)->band(1);
            $rem[$i] = $rem[$i]->copy->blsft(1)->band($MASK64)->badd($carry);
            $carry = $next;
        }
        my $w = $wide->[int($bit / 64)]->copy->brsft($bit % 64)->band(1);
        $rem[0]->bior($w);
        if ($rem[4]->bcmp(zero) > 0 || p_ge(\@rem, $m)) {
            p_sub5_by4(\@rem, $m);
        }
    }
    return [ @rem[0..3] ];
}

sub p_mul_mod {    # 8-limb schoolbook product + p_rem_wide
    my ($a, $b, $m) = @_;
    my @wide = map { zero } (0..7);
    for my $i (0..3) {
        my $carry = zero;
        for my $j (0..3) {
            my $idx = $i + $j;
            my $prod = $a->[$i]->copy->bmul($b->[$j]);
            my $v = $wide[$idx]->copy->badd($prod)->badd($carry);
            $wide[$idx] = $v->copy->band($MASK64);
            $carry      = $v->copy->brsft(64);
        }
        my $k = $i + 4;
        while ($carry->bcmp(zero) > 0 && $k < 8) {
            my $v = $wide[$k]->copy->badd($carry);
            $wide[$k] = $v->copy->band($MASK64);
            $carry    = $v->copy->brsft(64);
            $k++;
        }
    }
    return p_rem_wide(\@wide, $m);
}

sub p_reduce {    # 256-bit value mod m (zero-extended to 512 bits)
    my ($v, $m) = @_;
    return p_rem_wide([ @$v, zero, zero, zero, zero ], $m);
}

sub p_pow_mod {    # square-and-multiply over 256 bits (Fermat inverse path)
    my ($base, $exp, $m) = @_;
    my $result = limbs_from_hex32("0000000000000000000000000000000000000000000000000000000000000001");
    for (my $bit = 255; $bit >= 0; $bit--) {
        $result = p_mul_mod($result, $result, $m);
        my $b = $exp->[int($bit / 64)]->copy->brsft($bit % 64)->band(1);
        $result = p_mul_mod($result, $base, $m) if $b->bcmp(zero) > 0;
    }
    return $result;
}

# Modular inverse for the ported point math: extended Euclidean (the
# production inv_mod uses Fermat pow_mod, checked in the "field" suite).
sub p_inv_mod {
    my ($a, $m) = @_;
    my $old_r = $a->copy->bmod($m);
    my $r     = $m->copy;
    my $old_s = Math::BigInt->bone;
    my $s     = zero->copy;
    while ($r->bcmp(zero) > 0) {
        my ($q, $new_r) = $old_r->copy->bdiv($r);
        ($old_r, $r) = ($r, $new_r);
        my $new_s = $old_s->copy->bsub($q->bmul($s));
        ($old_s, $s) = ($s, $new_s);
    }
    die "inverse does not exist" unless $old_r->bcmp(Math::BigInt->bone) == 0;
    return $old_s->bmod($m);
}

# point ops: {x, y} limb arrays, or undef for infinity
sub p_point_double {
    my ($pt, $m) = @_;
    my $three = limbs_from_hex32("0000000000000000000000000000000000000000000000000000000000000003");
    my $x2 = p_mul_mod($pt->{x}, $pt->{x}, $m);
    my $numerator   = p_sub_mod(p_mul_mod($three, $x2, $m), $three, $m);
    my $denominator = p_add_mod($pt->{y}, $pt->{y}, $m);
    my $lambda = p_mul_mod($numerator,
        p_value_to_limbs(p_inv_mod(p_limbs_to_value($denominator), $m)), $m);
    my $x3 = p_sub_mod(p_mul_mod($lambda, $lambda, $m), p_add_mod($pt->{x}, $pt->{x}, $m), $m);
    my $y3 = p_sub_mod(p_mul_mod($lambda, p_sub_mod($pt->{x}, $x3, $m), $m), $pt->{y}, $m);
    return { x => $x3, y => $y3 };
}

sub p_point_add {
    my ($a, $b, $m) = @_;
    return $b if !defined $a;
    return $a if !defined $b;
    return p_point_double($a, $m)
        if $a->{x}->bcmp($b->{x}) == 0 && $a->{y}->bcmp($b->{y}) == 0;
    return undef if $a->{x}->bcmp($b->{x}) == 0;    # P + (-P)
    my $lambda = p_mul_mod(
        p_sub_mod($b->{y}, $a->{y}, $m),
        p_value_to_limbs(p_inv_mod(p_limbs_to_value(p_sub_mod($b->{x}, $a->{x}, $m)), $m)),
        $m,
    );
    my $x3 = p_sub_mod(p_sub_mod(p_mul_mod($lambda, $lambda, $m), $a->{x}, $m), $b->{x}, $m);
    my $y3 = p_sub_mod(p_mul_mod($lambda, p_sub_mod($a->{x}, $x3, $m), $m), $a->{y}, $m);
    return { x => $x3, y => $y3 };
}

sub p_scalar_mul {
    my ($k, $g, $m) = @_;    # k: 4 limbs; g: point
    my $result;
    for (my $bit = 255; $bit >= 0; $bit--) {
        $result = p_point_double($result, $m) if defined $result;
        my $b = $k->[int($bit / 64)]->copy->brsft($bit % 64)->band(1);
        $result = p_point_add($result, $g, $m) if $b->bcmp(zero) > 0;
    }
    return $result;
}

sub p_shr1 {
    my ($v) = @_;
    my @out;
    for my $i (0..3) {
        my $carry_bit = $i + 1 < 4 ? $v->[$i + 1]->copy->band(1) : zero;
        $out[$i] = $v->[$i]->copy->brsft(1)
            ->bior($carry_bit->bcmp(zero) > 0 ? Math::BigInt->new(2)->bpow(63) : zero);
    }
    return \@out;
}

sub p_is_zero {
    my ($v) = @_;
    for my $limb (@$v) {
        return 0 if $limb->bcmp(zero) != 0;
    }
    return 1;
}

# Ported es256_sign: digest/nonce as 32-byte hex strings; returns (r_hex, s_hex).
sub p_es256_sign {
    my ($scalar_limbs, $digest_hex, $nonce_hex) = @_;
    my $n_limbs = limbs_from_hex32($N_HEX);
    my $z = p_reduce(limbs_from_hex32($digest_hex), $n_limbs);
    my $half_n = p_shr1($n_limbs);
    my $k = p_reduce(limbs_from_hex32($nonce_hex), $n_limbs);
    die "nonce reduces to zero" if p_is_zero($k);
    my $point = p_scalar_mul($k, $G_PORT, limbs_from_hex32($P_HEX));
    die "point at infinity" unless defined $point;
    my $r = p_reduce($point->{x}, $n_limbs);
    die "r is zero" if p_is_zero($r);
    my $rd = p_mul_mod($r, $scalar_limbs, $n_limbs);
    my $z_plus_rd = p_add_mod($z, $rd, $n_limbs);
    my $s = p_mul_mod(p_value_to_limbs(p_inv_mod(p_limbs_to_value($k), $n_limbs)),
                      $z_plus_rd, $n_limbs);
    die "s is zero" if p_is_zero($s);
    # low-S normalization (mirrors Rust: s > n>>1 -> n - s)
    $s = p_sub_mod($n_limbs, $s, $n_limbs)
        if p_limbs_to_value($s)->bcmp(p_limbs_to_value($half_n)) > 0;
    return (limbs_to_hex32($r), limbs_to_hex32($s));
}

# ------------------------------------------- straightforward reference
sub r_add { my ($a, $b) = @_; $a->copy->badd($b)->bmod($P) }
sub r_sub { my ($a, $b) = @_; $a->copy->bsub($b)->badd($P)->bmod($P) }
sub r_mul { my ($a, $b) = @_; $a->copy->bmul($b)->bmod($P) }
sub r_invmod {
    my ($a, $m) = @_;
    my $old_r = $a->copy->bmod($m);
    my $r     = $m->copy;
    my $old_s = Math::BigInt->bone;
    my $s     = zero->copy;
    while ($r->bcmp(zero) > 0) {
        my ($q, $new_r) = $old_r->copy->bdiv($r);
        ($old_r, $r) = ($r, $new_r);
        my $new_s = $old_s->copy->bsub($q->bmul($s));
        ($old_s, $s) = ($s, $new_s);
    }
    return $old_s->bmod($m);
}
# Reference affine point math (for the verification-equation check).
sub r_point_double {
    my ($pt) = @_;
    my $three = Math::BigInt->new(3);
    my $x2 = r_mul($pt->{x}, $pt->{x});
    my $lambda = r_mul(r_sub(r_mul($three, $x2), $three), r_invmod(r_add($pt->{y}, $pt->{y}), $P));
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
    return undef if $a->{x}->bcmp($b->{x}) == 0;
    my $lambda = r_mul(r_sub($b->{y}, $a->{y}), r_invmod(r_sub($b->{x}, $a->{x}), $P));
    my $x3 = r_sub(r_sub(r_mul($lambda, $lambda), $a->{x}), $b->{x});
    my $y3 = r_sub(r_mul($lambda, r_sub($a->{x}, $x3)), $a->{y});
    return { x => $x3, y => $y3 };
}
sub r_scalar_mul {
    my ($k, $g) = @_;    # k: BigInt in [1, n)
    my $result;
    for (my $bit = 255; $bit >= 0; $bit--) {
        $result = r_point_double($result) if defined $result;
        my $b = $k->copy->brsft($bit)->band(1);
        $result = r_point_add($result, $g) if $b->bcmp(zero) > 0;
    }
    return $result;
}
sub rand_field_elem {
    my ($hex) = @_;
    return Math::BigInt->from_hex("0x" . $hex)->bmod($P);
}

# ================================================================ suites

sub suite_field {
    # 1. Limb encoding round-trips the prime.
    {
        my $p_limbs = limbs_from_hex32($P_HEX);
        check("limb encoding round-trips P-256 prime",
            limbs_to_hex32($p_limbs) eq $P_HEX, limbs_to_hex32($p_limbs));
    }

    # 2. Generator on curve: y^2 = x^3 - 3x + b.
    {
        my $three = Math::BigInt->new(3);
        my $lhs = r_mul($GYb, $GYb);
        my $x3  = r_mul(r_mul($GXb, $GXb), $GXb);
        my $rhs = r_sub(r_add($x3, $Bb), r_mul($three, $GXb));
        check("generator satisfies curve equation", $lhs->bcmp($rhs) == 0);
    }

    # 3. Field-op fuzz: ported limb structure vs reference, boundary cases.
    {
        my $ok = 1;
        my $detail = "";
        my $P_limbs = limbs_from_hex32($P_HEX);
        for my $c ([ zero, zero ],
                   [ Math::BigInt->bone, $P->copy->bdec ],
                   [ $P->copy->bdec, $P->copy->bdec ],
                   [ $P->copy->bdec, Math::BigInt->bone ],
                   [ Math::BigInt->new("0xdeadbeef"), Math::BigInt->new("0xfeedface") ],
                   [ rand_field_elem("a" x 62 . "11"), rand_field_elem("f" x 62 . "22") ],
                   [ rand_field_elem("3" x 63 . "7"), rand_field_elem("9" x 63 . "5") ]) {
            my ($a, $b) = @$c;
            $a = $a->copy->bmod($P);
            $b = $b->copy->bmod($P);
            my $A = limbs_from_hex32(hexpad($a));
            my $B = limbs_from_hex32(hexpad($b));
            my $checks = [
                [ "add", p_add_mod($A, $B, $P_limbs), r_add($a, $b) ],
                [ "sub", p_sub_mod($A, $B, $P_limbs), r_sub($a, $b) ],
                [ "mul", p_mul_mod($A, $B, $P_limbs), r_mul($a, $b) ],
                [ "reduce", p_reduce($A, $P_limbs), $a->copy ],
            ];
            for my $t (@$checks) {
                my ($name, $got_limbs, $want) = @$t;
                my $got_hex = limbs_to_hex32($got_limbs);
                my $want_hex = hexpad($want);
                if ($got_hex ne $want_hex) {
                    $ok = 0;
                    $detail = "$name: a=" . hexpad($a) . " b=" . hexpad($b)
                        . " got $got_hex want $want_hex";
                    last;
                }
            }
            last unless $ok;
        }
        check("fuzz: field ops (ported limb structure vs reference, boundary cases)", $ok, $detail);
    }

    # 4. Fermat inv_mod path: a * a^(p-2) mod p == 1 via p_pow_mod.
    {
        my $ok = 1;
        my $detail = "";
        my $P_limbs = limbs_from_hex32($P_HEX);
        my $two_limbs = limbs_from_hex32("0000000000000000000000000000000000000000000000000000000000000002");
        for my $a_hex ("0000000000000000000000000000000000000000000000000000000000000002",
                       "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe") {
            my $a = Math::BigInt->from_hex("0x$a_hex");    # already < p
            my $a_limbs = limbs_from_hex32($a_hex);
            my $exp = p_sub_mod($P_limbs, $two_limbs, $P_limbs);    # p - 2
            my $inv = p_pow_mod($a_limbs, $exp, $P_limbs);          # a^(p-2)
            my $product = p_mul_mod($inv, $a_limbs, $P_limbs);
            my $one = limbs_from_hex32("0000000000000000000000000000000000000000000000000000000000000001");
            if (limbs_to_hex32($product) ne limbs_to_hex32($one)) {
                $ok = 0;
                $detail = "a * a^(p-2) != 1 for a=$a_hex";
                last;
            }
        }
        check("Fermat inv_mod path (a * a^(p-2) mod p == 1)", $ok, $detail);
    }
}

sub suite_sign {
    # 5. Embedded KAT from push.rs tests::p256_known_answers:
    #    scalar 0x11*32, nonce 0x22*32, digest 0xab*32, low-S normalized.
    {
        my $scalar = limbs_from_hex32("11" x 32);
        my ($r, $s) = p_es256_sign($scalar, "ab" x 32, "22" x 32);
        my $want_r = "d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf3";
        my $want_s = "4d0f2badbe551e8d65ee0b618db5b1051951e580b4e8ff83e46d12feac20a475";
        check("KAT: fixed-nonce r matches repo test vector", $r eq $want_r, "computed $r");
        check("KAT: fixed-nonce s matches repo test vector", $s eq $want_s, "computed $s");
    }

    # 6. Verification equation: r == x(u1*G + u2*Q) mod n with a random d
    #    and nonce, using the ported signer; Q and the verification math
    #    use the independent reference implementation.
    {
        my $ok = 1;
        my $detail = "";
        for my $round (1..2) {
            my $d = rand_field_elem("c" x 62 . "33");
            $d->binc if $d->bcmp(zero) == 0;
            my $nonce = Math::BigInt->from_hex("0x" . ("7" x 62 . "e" . $round));
            my $digest = Math::BigInt->from_hex("0x" . ("5" x 62 . "a" . $round));
            my ($r_hex, $s_hex) = p_es256_sign(
                limbs_from_hex32(hexpad($d)),
                hexpad($digest),
                hexpad($nonce),
            );
            my $q = r_scalar_mul($d, $G_REF);
            if (!defined $q) {
                $ok = 0; $detail = "round $round: Q at infinity"; last;
            }
            my $r = Math::BigInt->from_hex("0x$r_hex");
            my $s = Math::BigInt->from_hex("0x$s_hex");
            my $z = $digest->copy->bmod($N);
            my $w = r_invmod($s, $N);
            my $u1 = $z->copy->bmul($w)->bmod($N);
            my $u2 = $r->copy->bmul($w)->bmod($N);
            my $sum = r_point_add(r_scalar_mul($u1, $G_REF), r_scalar_mul($u2, $q));
            if (!defined $sum) {
                $ok = 0; $detail = "round $round: verification point at infinity"; last;
            }
            my $xv = $sum->{x}->copy->bmod($N);
            if (hexpad($xv) ne $r_hex) {
                $ok = 0;
                $detail = "round $round: x(u1*G+u2*Q) mod n = " . hexpad($xv) . " != r = $r_hex";
                last;
            }
            # low-S canonicality
            if ($s->binc->binc->bmul($s)->bcmp(Math::BigInt->new(2)->bmul($N)) > 0) {
                # noop guard; explicit check below
            }
            if (Math::BigInt->new(2)->bmul($s)->bcmp($N) > 0) {
                $ok = 0; $detail = "round $round: s not low-S (2s > n)"; last;
            }
        }
        check("verification equation r == x(u1*G + u2*Q) mod n + low-S (2 rounds)", $ok, $detail);
    }

    # 7. Point-math spot checks: G + G == 2G (ported doubling vs addition).
    {
        my $P_limbs = limbs_from_hex32($P_HEX);
        my $dbl = p_point_double($G_PORT, $P_limbs);
        my $add = p_point_add($G_PORT, $G_PORT, $P_limbs);
        check("point math: G+G == point_double(G)",
            defined $add && limbs_to_hex32($dbl->{x}) eq limbs_to_hex32($add->{x})
            && limbs_to_hex32($dbl->{y}) eq limbs_to_hex32($add->{y}));
        # 3G via two additions vs reference
        my $g2 = p_point_add($G_PORT, $G_PORT, $P_limbs);
        my $g3 = p_point_add($g2, $G_PORT, $P_limbs);
        my $r3 = r_scalar_mul(Math::BigInt->new(3), $G_REF);
        check("point math: 3G == reference 3G",
            defined $g3 && limbs_to_hex32($g3->{x}) eq hexpad($r3->{x})
            && limbs_to_hex32($g3->{y}) eq hexpad($r3->{y}));
    }
}

suite_field() if $SUITE eq "field" || $SUITE eq "all";
suite_sign() if $SUITE eq "sign" || $SUITE eq "all";

print "\n", $failures == 0 ? "ALL CHECKS PASSED" : "$failures CHECK(S) FAILED", "\n";
exit($failures == 0 ? 0 : 1);
