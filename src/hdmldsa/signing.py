"""ML-DSA.Sign_internal with configurable bounds (spec 9.2, 9.3)."""

import hashlib


def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def sign_internal(alg, rho, k, tr, s1, s2, t0, m_prime, rnd, beta_z, beta_r):
    """FIPS 204 Algorithm 7 with beta_z in the z test and beta_r in the low-bits test.

    Standard mode is beta_z = beta_r = beta; mode T4 is beta_z = beta_r = 2*beta.
    Returns (signature, iterations).
    """
    s1_hat, s2_hat, t0_hat = s1.to_ntt(), s2.to_ntt(), t0.to_ntt()
    a_hat = alg._expand_matrix_from_seed(rho)
    mu = _shake(tr + m_prime, 64)
    rho_pp = _shake(k + rnd + mu, 64)
    kappa, iterations, alpha = 0, 0, alg.gamma_2 << 1
    while True:
        iterations += 1
        y = alg._expand_mask_vector(rho_pp, kappa)
        w = (a_hat @ y.to_ntt()).from_ntt()
        kappa += alg.l
        w1 = w.high_bits(alpha)
        c_tilde = _shake(mu + w1.bit_pack_w(alg.gamma_2), alg.c_tilde_bytes)
        c_hat = alg.R.sample_in_ball(c_tilde, alg.tau).to_ntt()
        z = y + s1_hat.scale(c_hat).from_ntt()
        cs2 = s2_hat.scale(c_hat).from_ntt()
        r0 = (w - cs2).low_bits(alpha)
        ct0 = t0_hat.scale(c_hat).from_ntt()
        if z.check_norm_bound(alg.gamma_1 - beta_z):
            continue
        if r0.check_norm_bound(alg.gamma_2 - beta_r):
            continue
        if ct0.check_norm_bound(alg.gamma_2):
            continue
        h = (-ct0).make_hint(w - cs2 + ct0, alpha)
        if h.sum_hint() <= alg.omega:
            return alg._pack_sig(c_tilde, z, h), iterations
