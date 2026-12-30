/* 	$OpenBSD: test_sshkey.c,v 1.41 2026/12/26 07:01:48 djm Exp $ */
/*
 * Regress test for sshkey.h key management API
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <sys/types.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef WITH_OPENSSL
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>
#endif

#include "../test_helper/test_helper.h"

#include "ssherr.h"
#include "sshbuf.h"
#define SSHBUF_INTERNAL 1	/* access internals for testing */
#include "sshkey.h"

#include "authfile.h"
#include "common.h"
#include "ssh2.h"

void sshkey_tests(void);
void sshkey_benchmarks(void);
int sshkey_copy_public_sk(const struct sshkey *from, struct sshkey *to);

static void
put_opt(struct sshbuf *b, const char *name, const char *value)
{
	struct sshbuf *sect;

	sect = sshbuf_new();
	ASSERT_PTR_NE(sect, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(b, name), 0);
	if (value != NULL)
		ASSERT_INT_EQ(sshbuf_put_cstring(sect, value), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(b, sect), 0);
	sshbuf_free(sect);
}

static void
copy_file_mode(const char *src, const char *dst, mode_t mode)
{
	struct sshbuf *buf = NULL;

	ASSERT_INT_EQ(sshbuf_load_file(src, &buf), 0);
	ASSERT_PTR_NE(buf, NULL);
	ASSERT_INT_EQ(sshbuf_write_file(dst, buf), 0);
	ASSERT_INT_EQ(chmod(dst, mode), 0);
	sshbuf_free(buf);
}

#ifdef WITH_OPENSSL
static void
build_cert(struct sshbuf *b, struct sshkey *k, const char *type,
    struct sshkey *sign_key, struct sshkey *ca_key,
    const char *sig_alg)
{
	struct sshbuf *ca_buf, *pk, *principals, *critopts, *exts;
	u_char *sigblob;
	size_t siglen;

	ca_buf = sshbuf_new();
	ASSERT_PTR_NE(ca_buf, NULL);
	ASSERT_INT_EQ(sshkey_putb(ca_key, ca_buf), 0);

	/*
	 * Get the public key serialisation by rendering the key and skipping
	 * the type string. This is a bit of a hack :/
	 */
	pk = sshbuf_new();
	ASSERT_PTR_NE(pk, NULL);
	ASSERT_INT_EQ(sshkey_putb_plain(k, pk), 0);
	ASSERT_INT_EQ(sshbuf_skip_string(pk), 0);

	principals = sshbuf_new();
	ASSERT_PTR_NE(principals, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(principals, "gsamsa"), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(principals, "gregor"), 0);

	critopts = sshbuf_new();
	ASSERT_PTR_NE(critopts, NULL);
	put_opt(critopts, "force-command", "/usr/local/bin/nethack");
	put_opt(critopts, "source-address", "192.168.0.0/24,127.0.0.1,::1");

	exts = sshbuf_new();
	ASSERT_PTR_NE(exts, NULL);
	put_opt(critopts, "permit-X11-forwarding", NULL);

	ASSERT_INT_EQ(sshbuf_put_cstring(b, type), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(b, "noncenoncenonce!"), 0); /* nonce */
	ASSERT_INT_EQ(sshbuf_putb(b, pk), 0); /* public key serialisation */
	ASSERT_INT_EQ(sshbuf_put_u64(b, 1234), 0); /* serial */
	ASSERT_INT_EQ(sshbuf_put_u32(b, SSH2_CERT_TYPE_USER), 0); /* type */
	ASSERT_INT_EQ(sshbuf_put_cstring(b, "gregor"), 0); /* key ID */
	ASSERT_INT_EQ(sshbuf_put_stringb(b, principals), 0); /* principals */
	ASSERT_INT_EQ(sshbuf_put_u64(b, 0), 0); /* start */
	ASSERT_INT_EQ(sshbuf_put_u64(b, 0xffffffffffffffffULL), 0); /* end */
	ASSERT_INT_EQ(sshbuf_put_stringb(b, critopts), 0); /* options */
	ASSERT_INT_EQ(sshbuf_put_stringb(b, exts), 0); /* extensions */
	ASSERT_INT_EQ(sshbuf_put_string(b, NULL, 0), 0); /* reserved */
	ASSERT_INT_EQ(sshbuf_put_stringb(b, ca_buf), 0); /* signature key */
	ASSERT_INT_EQ(sshkey_sign(sign_key, &sigblob, &siglen,
	    sshbuf_ptr(b), sshbuf_len(b), sig_alg, NULL, NULL, 0), 0);
	ASSERT_INT_EQ(sshbuf_put_string(b, sigblob, siglen), 0); /* signature */

	free(sigblob);
	sshbuf_free(ca_buf);
	sshbuf_free(exts);
	sshbuf_free(critopts);
	sshbuf_free(principals);
	sshbuf_free(pk);
}
#endif /* WITH_OPENSSL */

static void
signature_test(struct sshkey *k, struct sshkey *bad, const char *sig_alg,
    const u_char *d, size_t l)
{
	size_t len;
	u_char *sig;

	ASSERT_INT_EQ(sshkey_sign(k, &sig, &len, d, l, sig_alg,
	    NULL, NULL, 0), 0);
	ASSERT_SIZE_T_GT(len, 8);
	ASSERT_PTR_NE(sig, NULL);
	ASSERT_INT_EQ(sshkey_verify(k, sig, len, d, l, NULL, 0, NULL), 0);
	ASSERT_INT_NE(sshkey_verify(bad, sig, len, d, l, NULL, 0, NULL), 0);
	/* Fuzz test is more comprehensive, this is just a smoke test */
	sig[len - 5] ^= 0x10;
	ASSERT_INT_NE(sshkey_verify(k, sig, len, d, l, NULL, 0, NULL), 0);
	free(sig);
}

static void
signature_bench(const char *name, int ktype, int bits, const char *sig_alg,
    const u_char *d, size_t l)
{
	struct sshkey *k;
	size_t len;
	u_char *sig;
	char testname[256];

	snprintf(testname, sizeof(testname), "sign %s", name);
	TEST_START(testname);
	ASSERT_INT_EQ(sshkey_generate(ktype, bits, &k), 0);
	ASSERT_PTR_NE(k, NULL);

	BENCH_START(testname);
	ASSERT_INT_EQ(sshkey_sign(k, &sig, &len, d, l, sig_alg,
	    NULL, NULL, 0), 0);
	free(sig);
	BENCH_FINISH("sign");

	sshkey_free(k);
	TEST_DONE();
}

static void
verify_bench(const char *name, int ktype, int bits, const char *sig_alg,
    const u_char *d, size_t l)
{
	struct sshkey *k;
	size_t len;
	u_char *sig;
	char testname[256];

	snprintf(testname, sizeof(testname), "verify %s", name);
	TEST_START(testname);
	ASSERT_INT_EQ(sshkey_generate(ktype, bits, &k), 0);
	ASSERT_PTR_NE(k, NULL);

	ASSERT_INT_EQ(sshkey_sign(k, &sig, &len, d, l, sig_alg,
	    NULL, NULL, 0), 0);
	BENCH_START(testname);
	ASSERT_INT_EQ(sshkey_verify(k, sig, len, d, l, NULL, 0, NULL), 0);
	BENCH_FINISH("verify");

	free(sig);
	sshkey_free(k);
	TEST_DONE();
}

static void
banana(u_char *s, size_t l)
{
	size_t o;
	const u_char the_banana[] = { 'b', 'a', 'n', 'a', 'n', 'a' };

	for (o = 0; o < l; o += sizeof(the_banana)) {
		if (l - o < sizeof(the_banana)) {
			memcpy(s + o, "nanananana", l - o);
			break;
		}
		memcpy(s + o, the_banana, sizeof(the_banana));
	}
}

static void
signature_tests(struct sshkey *k, struct sshkey *bad, const char *sig_alg)
{
	u_char i, buf[2049];
	size_t lens[] = {
		1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 127, 128, 129,
		255, 256, 257, 1023, 1024, 1025, 2047, 2048, 2049
	};

	for (i = 0; i < (sizeof(lens)/sizeof(lens[0])); i++) {
		test_subtest_info("%s key, banana length %zu",
		    sshkey_type(k), lens[i]);
		banana(buf, lens[i]);
		signature_test(k, bad, sig_alg, buf, lens[i]);
	}
}

static void
signature_benchmark(const char *name, int ktype, int bits,
    const char *sig_alg, int bench_verify)
{
	u_char buf[256];

	banana(buf, sizeof(buf));
	if (bench_verify)
		verify_bench(name, ktype, bits, sig_alg, buf, sizeof(buf));
	else
		signature_bench(name, ktype, bits, sig_alg, buf, sizeof(buf));
}

static struct sshkey *
get_private(const char *n)
{
	struct sshbuf *b;
	struct sshkey *ret;

	b = load_file(n);
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(b, "", &ret, NULL), 0);
	sshbuf_free(b);
	return ret;
}

static char *
load_public_text_line(const char *name)
{
	struct sshbuf *b;
	char *ret;

	b = load_text_file(name);
	ret = strdup((const char *)sshbuf_ptr(b));
	ASSERT_PTR_NE(ret, NULL);
	sshbuf_free(b);
	return ret;
}

void
sshkey_tests(void)
{
	struct sshkey *k1 = NULL, *k2 = NULL, *k3 = NULL;
#ifdef WITH_OPENSSL
	struct sshkey *k4 = NULL;
#endif
	struct sshkey *kr = NULL, *kd = NULL, *ke = NULL, *kf = NULL;
	struct sshkey *kcert = NULL;
	struct sshbuf *b = NULL;

	TEST_START("new invalid");
	k1 = sshkey_new(-42);
	ASSERT_PTR_EQ(k1, NULL);
	TEST_DONE();

	TEST_START("new/free KEY_UNSPEC");
	k1 = sshkey_new(KEY_UNSPEC);
	ASSERT_PTR_NE(k1, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

#ifdef WITH_OPENSSL
	TEST_START("new/free KEY_RSA");
	k1 = sshkey_new(KEY_RSA);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k1->pkey, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("new/free KEY_ECDSA");
	k1 = sshkey_new(KEY_ECDSA);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_EQ(k1->pkey, NULL);  /* Can't allocate without NID */
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();
#endif /* WITH_OPENSSL */

	TEST_START("new/free KEY_ED25519");
	k1 = sshkey_new(KEY_ED25519);
	ASSERT_PTR_NE(k1, NULL);
	/* These should be blank until key loaded or generated */
	ASSERT_PTR_EQ(k1->ed25519_sk, NULL);
	ASSERT_PTR_EQ(k1->ed25519_pk, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("new/free KEY_MLDSA44_ED25519");
	k1 = sshkey_new(KEY_MLDSA44_ED25519);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_EQ(k1->mldsa_ed25519_sk, NULL);
	ASSERT_PTR_EQ(k1->mldsa_ed25519_pk, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

#ifdef WITH_OPENSSL
	TEST_START("new/free KEY_MLDSA87_P384");
	k1 = sshkey_new(KEY_MLDSA87_P384);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_EQ(k1->mldsa87_sk, NULL);
	ASSERT_PTR_EQ(k1->mldsa87_pk, NULL);
	ASSERT_PTR_EQ(k1->pkey, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("generate KEY_RSA too small modulus");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 128, &k1),
	    SSH_ERR_KEY_LENGTH);
	ASSERT_PTR_EQ(k1, NULL);
	TEST_DONE();

	TEST_START("generate KEY_RSA too large modulus");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 1 << 20, &k1),
	    SSH_ERR_KEY_LENGTH);
	ASSERT_PTR_EQ(k1, NULL);
	TEST_DONE();


	TEST_START("generate KEY_ECDSA wrong bits");
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 42, &k1),
	    SSH_ERR_KEY_LENGTH);
	ASSERT_PTR_EQ(k1, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("generate KEY_RSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 767, &kr),
	    SSH_ERR_KEY_LENGTH);
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 3072, &kr), 0);
	ASSERT_PTR_NE(kr, NULL);
	ASSERT_PTR_NE(EVP_PKEY_get0_RSA(kr->pkey), NULL);
	ASSERT_PTR_NE(rsa_n(kr), NULL);
	ASSERT_PTR_NE(rsa_e(kr), NULL);
	ASSERT_PTR_NE(rsa_p(kr), NULL);
	ASSERT_INT_EQ(BN_num_bits(rsa_n(kr)), 3072);
	TEST_DONE();


	TEST_START("generate KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 384, &ke), 0);
	ASSERT_PTR_NE(ke, NULL);
	ASSERT_PTR_NE(EVP_PKEY_get0_EC_KEY(ke->pkey), NULL);
	ASSERT_PTR_NE(EC_KEY_get0_public_key(EVP_PKEY_get0_EC_KEY(ke->pkey)),
	    NULL);
	ASSERT_PTR_NE(EC_KEY_get0_private_key(EVP_PKEY_get0_EC_KEY(ke->pkey)),
	    NULL);
	TEST_DONE();
#endif /* WITH_OPENSSL */

	TEST_START("generate KEY_ED25519");
	ASSERT_INT_EQ(sshkey_generate(KEY_ED25519, 256, &kf), 0);
	ASSERT_PTR_NE(kf, NULL);
	ASSERT_INT_EQ(kf->type, KEY_ED25519);
	ASSERT_PTR_NE(kf->ed25519_pk, NULL);
	ASSERT_PTR_NE(kf->ed25519_sk, NULL);
	TEST_DONE();

	TEST_START("generate KEY_MLDSA44_ED25519");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA44_ED25519, 256, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA44_ED25519);
	ASSERT_PTR_NE(k1->mldsa_ed25519_pk, NULL);
	ASSERT_PTR_NE(k1->mldsa_ed25519_sk, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("private serialize/deserialize KEY_ED25519");
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_private_serialize(kf, b), 0);
	ASSERT_INT_EQ(sshkey_private_deserialize(b, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(sshkey_equal(kf, k1), 1);
	sshkey_free(k1);
	k1 = NULL;
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();

#ifdef WITH_RUST_CRYPTO
	TEST_START("private deserialize rejects unknown key type");
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(b, "ssh-unknown"), 0);
	ASSERT_INT_EQ(sshkey_private_deserialize(b, &k1),
	    SSH_ERR_KEY_TYPE_UNKNOWN);
	ASSERT_PTR_EQ(k1, NULL);
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();
#endif /* WITH_RUST_CRYPTO */

	TEST_START("private serialize rejects cert without certblob");
	k1 = sshkey_new(KEY_ED25519_CERT);
	ASSERT_PTR_NE(k1, NULL);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_private_serialize(k1, b), SSH_ERR_INVALID_ARGUMENT);
	sshbuf_free(b);
	b = NULL;
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("private serialize rejects invalid key type");
	k1 = sshkey_new(KEY_UNSPEC);
	ASSERT_PTR_NE(k1, NULL);
	k1->type = 4242;
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
#ifdef WITH_RUST_CRYPTO
	ASSERT_INT_EQ(sshkey_private_serialize(k1, b),
	    SSH_ERR_KEY_TYPE_UNKNOWN);
#else
	ASSERT_INT_EQ(sshkey_private_serialize(k1, b),
	    SSH_ERR_INTERNAL_ERROR);
#endif
	sshbuf_free(b);
	b = NULL;
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("generate invalid key types");
	ASSERT_INT_EQ(sshkey_generate(KEY_ED25519_CERT, 256, &k1),
	    SSH_ERR_INVALID_ARGUMENT);
	ASSERT_PTR_EQ(k1, NULL);
	ASSERT_INT_EQ(sshkey_generate(4242, 256, &k1),
	    SSH_ERR_KEY_TYPE_UNKNOWN);
	ASSERT_PTR_EQ(k1, NULL);
	TEST_DONE();

	TEST_START("from private rejects invalid key type");
	k1 = sshkey_new(KEY_UNSPEC);
	ASSERT_PTR_NE(k1, NULL);
	k1->type = 4242;
	ASSERT_INT_EQ(sshkey_from_private(k1, &k2), SSH_ERR_KEY_TYPE_UNKNOWN);
	ASSERT_PTR_EQ(k2, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

#ifdef WITH_OPENSSL
	TEST_START("generate KEY_MLDSA87_P384");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA87_P384, 0, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA87_P384);
	ASSERT_PTR_NE(k1->mldsa87_pk, NULL);
	ASSERT_PTR_NE(k1->mldsa87_sk, NULL);
	ASSERT_PTR_NE(k1->pkey, NULL);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("demote KEY_RSA");
	ASSERT_INT_EQ(sshkey_from_private(kr, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(kr, k1);
	ASSERT_INT_EQ(k1->type, KEY_RSA);
	ASSERT_PTR_NE(EVP_PKEY_get0_RSA(k1->pkey), NULL);
	ASSERT_PTR_NE(rsa_n(k1), NULL);
	ASSERT_PTR_NE(rsa_e(k1), NULL);
	ASSERT_PTR_EQ(rsa_p(k1), NULL);
	TEST_DONE();

	TEST_START("equal KEY_RSA/demoted KEY_RSA");
	ASSERT_INT_EQ(sshkey_equal(kr, k1), 1);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();


	TEST_START("demote KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_from_private(ke, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(ke, k1);
	ASSERT_INT_EQ(k1->type, KEY_ECDSA);
	ASSERT_PTR_NE(EVP_PKEY_get0_EC_KEY(k1->pkey), NULL);
	ASSERT_INT_EQ(k1->ecdsa_nid, ke->ecdsa_nid);
	ASSERT_PTR_NE(EC_KEY_get0_public_key(EVP_PKEY_get0_EC_KEY(ke->pkey)),
	   NULL);
	ASSERT_PTR_EQ(EC_KEY_get0_private_key(EVP_PKEY_get0_EC_KEY(k1->pkey)),
	   NULL);
	TEST_DONE();

	TEST_START("equal KEY_ECDSA/demoted KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_equal(ke, k1), 1);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();
#endif /* WITH_OPENSSL */

	TEST_START("demote KEY_ED25519");
	ASSERT_INT_EQ(sshkey_from_private(kf, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(kf, k1);
	ASSERT_INT_EQ(k1->type, KEY_ED25519);
	ASSERT_PTR_NE(k1->ed25519_pk, NULL);
	ASSERT_PTR_EQ(k1->ed25519_sk, NULL);
	TEST_DONE();

	TEST_START("equal KEY_ED25519/demoted KEY_ED25519");
	ASSERT_INT_EQ(sshkey_equal(kf, k1), 1);
	sshkey_free(k1);
	k1 = NULL;
	TEST_DONE();

	TEST_START("demote KEY_MLDSA44_ED25519");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA44_ED25519, 256, &k2), 0);
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k2, k1);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA44_ED25519);
	ASSERT_PTR_NE(k1->mldsa_ed25519_pk, NULL);
	ASSERT_PTR_EQ(k1->mldsa_ed25519_sk, NULL);
	TEST_DONE();

	TEST_START("equal KEY_MLDSA44_ED25519/demoted KEY_MLDSA44_ED25519");
	ASSERT_INT_EQ(sshkey_equal(k2, k1), 1);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

#ifdef WITH_OPENSSL
	TEST_START("demote KEY_MLDSA87_P384");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA87_P384, 0, &k2), 0);
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1), 0);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k2, k1);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA87_P384);
	ASSERT_PTR_NE(k1->mldsa87_pk, NULL);
	ASSERT_PTR_EQ(k1->mldsa87_sk, NULL);
	ASSERT_PTR_NE(k1->pkey, NULL);
	ASSERT_PTR_NE(EVP_PKEY_get0_EC_KEY(k1->pkey), NULL);
	ASSERT_PTR_EQ(EC_KEY_get0_private_key(EVP_PKEY_get0_EC_KEY(k1->pkey)),
	    NULL);
	TEST_DONE();

	TEST_START("equal KEY_MLDSA87_P384/demoted KEY_MLDSA87_P384");
	ASSERT_INT_EQ(sshkey_equal(k2, k1), 1);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA87_P384, 0, &k1), 0);
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA87_P384, 0, &k2), 0);
	ASSERT_INT_EQ(sshkey_equal(k2, k1), 0);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("equal mismatched key types");
	ASSERT_INT_EQ(sshkey_equal(kd, kr), 0);
	ASSERT_INT_EQ(sshkey_equal(kd, ke), 0);
	ASSERT_INT_EQ(sshkey_equal(kr, ke), 0);
	ASSERT_INT_EQ(sshkey_equal(ke, kf), 0);
	ASSERT_INT_EQ(sshkey_equal(kd, kf), 0);
	TEST_DONE();

	TEST_START("equal different keys");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 3072, &k1), 0);
	ASSERT_INT_EQ(sshkey_equal(kr, k1), 0);
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 384, &k1), 0);
	ASSERT_INT_EQ(sshkey_equal(ke, k1), 0);
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_INT_EQ(sshkey_generate(KEY_ED25519, 256, &k1), 0);
	ASSERT_INT_EQ(sshkey_equal(kf, k1), 0);
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA44_ED25519, 256, &k1), 0);
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA44_ED25519, 256, &k2), 0);
	ASSERT_INT_EQ(sshkey_equal(k2, k1), 0);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();
#endif /* WITH_OPENSSL */

	TEST_START("metadata lookup helpers");
	ASSERT_INT_EQ(sshkey_type_from_name("unknown"), KEY_UNSPEC);
	ASSERT_INT_EQ(sshkey_type_plain(KEY_MLDSA87_P384_CERT),
	    KEY_MLDSA87_P384);
	ASSERT_INT_EQ(sshkey_type_plain(KEY_ECDSA_P384_SK_CERT),
	    KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(sshkey_type_from_name("ssh-ed25519"), KEY_ED25519);
	ASSERT_INT_EQ(sshkey_type_from_shortname("ED25519"), KEY_ED25519);
	ASSERT_INT_EQ(sshkey_type_plain(KEY_ED25519_CERT), KEY_ED25519);
	ASSERT_INT_EQ(sshkey_type_is_cert(KEY_ED25519_CERT), 1);
	k1 = sshkey_new(KEY_ED25519_CERT);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k1->cert, NULL);
	sshkey_free(k1);
	k1 = NULL;
#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	ASSERT_INT_EQ(sshkey_type_from_name("rsa-sha2-256"), KEY_RSA);
	ASSERT_INT_EQ(sshkey_type_from_shortname("RSA"), KEY_RSA);
	ASSERT_STRING_EQ(sshkey_sigalg_by_name("rsa-sha2-256"), "rsa-sha2-256");
	ASSERT_STRING_EQ(sshkey_sigalg_by_name("ssh-rsa-cert-v01@openssh.com"),
	    "ssh-rsa");
	{
		char *algs = sshkey_alg_list(0, 1, 1, ',');

		ASSERT_PTR_NE(algs, NULL);
		ASSERT_PTR_NE(strstr(algs, "ssh-ed25519"), NULL);
		ASSERT_PTR_NE(strstr(algs, "rsa-sha2-256"), NULL);
		ASSERT_PTR_EQ(strstr(algs, "ssh-rsa-cert-v01@openssh.com"), NULL);
		free(algs);
	}
	ASSERT_INT_EQ(sshkey_names_valid2("ssh-ed25519,rsa-sha2-256", 0, 1), 1);
	ASSERT_INT_EQ(sshkey_names_valid2("ssh-rsa-cert-v01@openssh.com", 0, 1), 0);
	ASSERT_INT_EQ(sshkey_names_valid2("ssh-*", 1, 0), 1);
	ASSERT_INT_EQ(sshkey_names_valid2("bogus-*", 1, 0), 0);
#endif
#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	ASSERT_INT_EQ(sshkey_ecdsa_nid_from_name("ecdsa-sha2-nistp384"),
	    NID_secp384r1);
	ASSERT_INT_EQ(sshkey_curve_name_to_nid("nistp384"), NID_secp384r1);
	ASSERT_INT_EQ(sshkey_curve_name_to_nid("bogus"), -1);
	ASSERT_INT_EQ(sshkey_curve_nid_to_bits(NID_secp384r1), 384);
	ASSERT_INT_EQ(sshkey_curve_nid_to_bits(-1), 0);
	ASSERT_STRING_EQ(sshkey_curve_nid_to_name(NID_secp384r1), "nistp384");
	ASSERT_PTR_EQ(sshkey_curve_nid_to_name(-1), NULL);
	ASSERT_INT_EQ(sshkey_ecdsa_bits_to_nid(384), NID_secp384r1);
	ASSERT_INT_EQ(sshkey_ecdsa_bits_to_nid(-1), -1);
#endif
	k1 = sshkey_new(KEY_ED25519);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_STRING_EQ(sshkey_type(k1), "ED25519");
	ASSERT_STRING_EQ(sshkey_ssh_name(k1), "ssh-ed25519");
	sshkey_free(k1);
	k1 = NULL;
#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs("ssh-rsa",
	    "rsa-sha2-256"), 1);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs("ssh-rsa",
	    "ssh-ed25519"), 0);
#endif
	k1 = sshkey_new(KEY_ED25519_CERT);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k1->cert, NULL);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), SSH_ERR_KEY_LACKS_CERTBLOB);
	sshbuf_free(b);
	b = NULL;
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_PTR_EQ(sshkey_new(4242), NULL);
	TEST_DONE();

#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	TEST_START("public blob roundtrip RSA");
	{
		char *line = load_public_text_line("rsa_1.pub");
		char *cp = line, *blob = NULL, *blob_end = NULL;
		struct sshbuf *raw = NULL, *ro = NULL;

		blob = strchr(line, ' ');
		ASSERT_PTR_NE(blob, NULL);
		while (*blob == ' ' || *blob == '\t')
			blob++;
		blob_end = strpbrk(blob, " \t");
		ASSERT_PTR_NE(blob_end, NULL);
		*blob_end = '\0';
		raw = sshbuf_new();
		ASSERT_PTR_NE(raw, NULL);
		ASSERT_INT_EQ(sshbuf_b64tod(raw, blob), 0);
		ro = sshbuf_from(sshbuf_ptr(raw), sshbuf_len(raw));
		ASSERT_PTR_NE(ro, NULL);
		ASSERT_INT_EQ(sshkey_fromb(ro, &k2), 0);
		ASSERT_PTR_NE(k2, NULL);
		sshkey_free(k2);
		k2 = NULL;
		sshbuf_free(ro);
		ro = NULL;
		ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(raw), sshbuf_len(raw), &k3), 0);
		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), 0);
		sshbuf_free(raw);
		raw = NULL;
		free(line);
	}
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k3, NULL);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	sshkey_free(k3);
	k3 = NULL;
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k3), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k3), 1);
	sshbuf_free(b);
	b = NULL;
	sshkey_free(k1);
	sshkey_free(k3);
	k1 = k3 = NULL;
	TEST_DONE();
#endif /* WITH_OPENSSL || WITH_RUST_CRYPTO */

	sshkey_free(kr);
	sshkey_free(kd);
	sshkey_free(ke);
	sshkey_free(kf);
	kr = kd = ke = kf = NULL;

	TEST_START("read public line ED25519");
	{
		char *line = load_public_text_line("ed25519_1.pub");
		char *cp = line;

		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), 0);
		ASSERT_INT_EQ(k1->type, KEY_ED25519);
		ASSERT_STRING_EQ(cp, "ED25519 test key #1");
		free(line);
		sshkey_free(k1);
		k1 = NULL;
	}
	TEST_DONE();

	TEST_START("public key algorithm allowlist");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_1.pub"),
	    &k1, NULL), 0);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_fromb_allowlist(b, &k2, "ssh-rsa", NULL),
	    SSH_ERR_KEY_ALG_UNSUPPORTED);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_reset(b);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_fromb_allowlist(b, &k2, "ssh-ed25519", NULL), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	sshbuf_free(b);
	b = NULL;
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("read public line invalid");
	{
		char *line = strdup("ssh-ed25519 !!! not-base64");
		char *cp = line;

		ASSERT_PTR_NE(line, NULL);
		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), SSH_ERR_INVALID_FORMAT);
		free(line);
		sshkey_free(k1);
		k1 = NULL;
	}
	TEST_DONE();

/* Pure without-openssl builds only support one public key type (Ed25519),
 * so there is no second supported type available for a mismatch check. */
#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	TEST_START("read public line type mismatch");
	{
		char *line = load_public_text_line("ed25519_1.pub");
		char *space = strchr(line, ' ');
		char *mismatch;
		char *cp;

		ASSERT_PTR_NE(space, NULL);
		mismatch = malloc(strlen("ssh-rsa") + strlen(space) + 1);
		ASSERT_PTR_NE(mismatch, NULL);
		snprintf(mismatch, strlen("ssh-rsa") + strlen(space) + 1,
		    "ssh-rsa%s", space);
		cp = mismatch;
		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), SSH_ERR_KEY_TYPE_MISMATCH);
		free(mismatch);
		free(line);
		sshkey_free(k1);
		k1 = NULL;
	}
	TEST_DONE();
#endif /* WITH_OPENSSL || WITH_RUST_CRYPTO */

#if defined(WITH_OPENSSL) || defined(WITH_RUST_CRYPTO)
	TEST_START("read public line ECDSA curve mismatch");
	{
		char *line = load_public_text_line("ecdsa_1.pub");
		char *cp = line;

		ASSERT_PTR_EQ(strstr(line, "ecdsa-sha2-nistp384 "), line);
		memcpy(line, "ecdsa-sha2-nistp256", strlen("ecdsa-sha2-nistp256"));
		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), SSH_ERR_EC_CURVE_MISMATCH);
		free(line);
		sshkey_free(k1);
		k1 = NULL;
	}
	TEST_DONE();

	TEST_START("read public line certificate");
	{
		char *line = load_public_text_line("ecdsa_1-cert.pub");
		char *cp = line;

		k1 = sshkey_new(KEY_UNSPEC);
		ASSERT_PTR_NE(k1, NULL);
		ASSERT_INT_EQ(sshkey_read(k1, &cp), 0);
		ASSERT_INT_EQ(k1->type, KEY_ECDSA_CERT);
		ASSERT_STRING_EQ(cp, "ECDSA test key #1");
		free(line);
		sshkey_free(k1);
		k1 = NULL;
	}
	TEST_DONE();
#endif /* WITH_OPENSSL || WITH_RUST_CRYPTO */

	TEST_START("certify key");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_1.pub"),
	    &k1, NULL), 0);
	k2 = get_private("ed25519_2");
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_PTR_NE(k1->cert, NULL);
	k1->cert->type = SSH2_CERT_TYPE_USER;
	k1->cert->serial = 1234;
	k1->cert->key_id = strdup("estragon");
	ASSERT_PTR_NE(k1->cert->key_id, NULL);
	k1->cert->principals = calloc(4, sizeof(*k1->cert->principals));
	ASSERT_PTR_NE(k1->cert->principals, NULL);
	k1->cert->principals[0] = strdup("estragon");
	k1->cert->principals[1] = strdup("vladimir");
	k1->cert->principals[2] = strdup("pozzo");
	k1->cert->principals[3] = strdup("lucky");
	ASSERT_PTR_NE(k1->cert->principals[0], NULL);
	ASSERT_PTR_NE(k1->cert->principals[1], NULL);
	ASSERT_PTR_NE(k1->cert->principals[2], NULL);
	ASSERT_PTR_NE(k1->cert->principals[3], NULL);
	k1->cert->nprincipals = 4;
	k1->cert->valid_after = 0;
	k1->cert->valid_before = (uint64_t)-1;
	sshbuf_free(k1->cert->critical);
	k1->cert->critical = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->critical, NULL);
	sshbuf_free(k1->cert->extensions);
	k1->cert->extensions = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->extensions, NULL);
	put_opt(k1->cert->critical, "force-command", "/usr/bin/true");
	put_opt(k1->cert->critical, "source-address", "127.0.0.1");
	put_opt(k1->cert->extensions, "permit-X11-forwarding", NULL);
	put_opt(k1->cert->extensions, "permit-agent-forwarding", NULL);
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1->cert->signature_key), 0);
	ASSERT_INT_EQ(sshkey_certify(k1, k2, NULL, NULL, NULL), 0);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_fromb_allowlist(b, &k3, NULL, "ssh-rsa"),
	    SSH_ERR_SIGN_ALG_UNSUPPORTED);
	ASSERT_PTR_EQ(k3, NULL);
	sshbuf_reset(b);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_fromb_allowlist(b, &k3, NULL, "ssh-ed25519"), 0);
	sshkey_free(k3);
	k3 = NULL;
	sshbuf_reset(b);
	ASSERT_INT_EQ(sshkey_putb_plain(k1, b), 0);
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k3), 0);
	ASSERT_INT_EQ(sshkey_from_private(k1, &kcert), 0);
	ASSERT_PTR_NE(kcert, NULL);
	ASSERT_INT_EQ(kcert->type, k1->type);
	ASSERT_PTR_NE(kcert->cert, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, kcert), 1);
	ASSERT_INT_EQ(sshbuf_put_u8(kcert->cert->certblob, 0), 0);
	ASSERT_INT_EQ(sshkey_equal(k1, kcert), 0);

	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	sshkey_free(kcert);
	k1 = k2 = k3 = kcert = NULL;
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();

	TEST_START("certify key MLDSA44-ED25519");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa44_ed25519_1.pub"), &k1, NULL), 0);
	k2 = get_private("mldsa44_ed25519_2");
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_PTR_NE(k1->cert, NULL);
	k1->cert->type = SSH2_CERT_TYPE_USER;
	k1->cert->serial = 1234;
	k1->cert->key_id = strdup("estragon");
	ASSERT_PTR_NE(k1->cert->key_id, NULL);
	k1->cert->principals = calloc(4, sizeof(*k1->cert->principals));
	ASSERT_PTR_NE(k1->cert->principals, NULL);
	k1->cert->principals[0] = strdup("estragon");
	k1->cert->principals[1] = strdup("vladimir");
	k1->cert->principals[2] = strdup("pozzo");
	k1->cert->principals[3] = strdup("lucky");
	ASSERT_PTR_NE(k1->cert->principals[0], NULL);
	ASSERT_PTR_NE(k1->cert->principals[1], NULL);
	ASSERT_PTR_NE(k1->cert->principals[2], NULL);
	ASSERT_PTR_NE(k1->cert->principals[3], NULL);
	k1->cert->nprincipals = 4;
	k1->cert->valid_after = 0;
	k1->cert->valid_before = (uint64_t)-1;
	sshbuf_free(k1->cert->critical);
	k1->cert->critical = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->critical, NULL);
	sshbuf_free(k1->cert->extensions);
	k1->cert->extensions = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->extensions, NULL);
	put_opt(k1->cert->critical, "force-command", "/usr/bin/true");
	put_opt(k1->cert->critical, "source-address", "127.0.0.1");
	put_opt(k1->cert->extensions, "permit-X11-forwarding", NULL);
	put_opt(k1->cert->extensions, "permit-agent-forwarding", NULL);
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1->cert->signature_key), 0);
	ASSERT_INT_EQ(sshkey_certify(k1, k2, NULL, NULL, NULL), 0);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k3), 0);
	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	k1 = k2 = k3 = NULL;
	sshbuf_reset(b);
	TEST_DONE();

	TEST_START("certified private roundtrip preserves cert");
	k1 = get_private("ed25519_1");
	kf = get_private("ed25519_1");
	k2 = get_private("ed25519_2");
	ASSERT_INT_EQ(sshkey_from_private(k1, &kcert), 0);
	ASSERT_PTR_NE(kcert, NULL);
	ASSERT_INT_EQ(sshkey_to_certified(kcert), 0);
	ASSERT_PTR_NE(kcert->cert, NULL);
	kcert->cert->type = SSH2_CERT_TYPE_USER;
	kcert->cert->serial = 4321;
	kcert->cert->key_id = strdup("agent-roundtrip");
	ASSERT_PTR_NE(kcert->cert->key_id, NULL);
	kcert->cert->principals = calloc(1, sizeof(*kcert->cert->principals));
	ASSERT_PTR_NE(kcert->cert->principals, NULL);
	kcert->cert->principals[0] = strdup("estragon");
	ASSERT_PTR_NE(kcert->cert->principals[0], NULL);
	kcert->cert->nprincipals = 1;
	kcert->cert->valid_after = 0;
	kcert->cert->valid_before = (uint64_t)-1;
	sshbuf_free(kcert->cert->critical);
	kcert->cert->critical = sshbuf_new();
	ASSERT_PTR_NE(kcert->cert->critical, NULL);
	sshbuf_free(kcert->cert->extensions);
	kcert->cert->extensions = sshbuf_new();
	ASSERT_PTR_NE(kcert->cert->extensions, NULL);
	put_opt(kcert->cert->extensions, "permit-agent-forwarding", NULL);
	ASSERT_INT_EQ(sshkey_from_private(k2, &kcert->cert->signature_key), 0);
	ASSERT_INT_EQ(sshkey_certify(kcert, k2, NULL, NULL, NULL), 0);
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_INT_EQ(sshkey_cert_copy(kcert, k1), 0);
	ASSERT_INT_EQ(sshkey_equal(k1, kf), 0);
	ASSERT_INT_EQ(sshkey_equal(kf, k1), 0);
	sshbuf_reset(b);
	{
		int r;
		r = sshkey_private_serialize(k1, b);
		ASSERT_INT_EQ(r, 0);
	}
	sshkey_free(kf);
	kf = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(b, &k3), 0);
	ASSERT_PTR_NE(k3, NULL);
	ASSERT_INT_EQ(k3->type, k1->type);
	ASSERT_PTR_NE(k3->cert, NULL);
	ASSERT_INT_EQ(sshbuf_len(k3->cert->certblob) > 0, 1);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k3), 1);

	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	sshkey_free(kcert);
	k1 = k2 = k3 = kcert = kf = NULL;
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();

	TEST_START("load private cert preserves cert");
	{
		char keypath[] = "/tmp/test_sshkey_load_private_cert.XXXXXX";
		char certpath[PATH_MAX];
		int fd, n;

		ASSERT_INT_NE((fd = mkstemp(keypath)), -1);
		ASSERT_INT_EQ(close(fd), 0);
		n = snprintf(certpath, sizeof(certpath), "%s-cert.pub", keypath);
		ASSERT_INT_GT(n, 0);
		ASSERT_INT_LT(n, (int)sizeof(certpath));
		copy_file_mode(test_data_file("ed25519_1"), keypath, 0600);
		copy_file_mode(test_data_file("ed25519_1-cert.pub"), certpath,
		    0644);
		ASSERT_INT_EQ(sshkey_load_private_cert(KEY_UNSPEC,
		    keypath, "", &k1), 0);
		ASSERT_INT_EQ(unlink(certpath), 0);
		ASSERT_INT_EQ(unlink(keypath), 0);
	}
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_PTR_NE(k1->cert, NULL);
	ASSERT_INT_EQ(sshbuf_len(k1->cert->certblob) > 0, 1);
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ed25519_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_PTR_NE(k2->cert, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_private_serialize(k1, b), 0);
	ASSERT_INT_EQ(sshkey_private_deserialize(b, &k3), 0);
	ASSERT_PTR_NE(k3, NULL);
	ASSERT_PTR_NE(k3->cert, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k3), 1);
	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	k1 = k2 = k3 = NULL;
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();

	TEST_START("cert copy rejects principal overflow");
	k1 = get_private("ed25519_1");
	k2 = get_private("ed25519_2");
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_PTR_NE(k1->cert, NULL);
	k1->cert->nprincipals = SSHKEY_CERT_MAX_PRINCIPALS + 1;
	ASSERT_INT_EQ(sshkey_cert_copy(k1, k2), SSH_ERR_INVALID_ARGUMENT);
	k1->cert->nprincipals = 0;
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

#ifdef WITH_RUST_CRYPTO
	TEST_START("copy public sk rejects missing application");
	/*
	 * This exercises the Rust-side validation guard directly. The plain C path
	 * does not reject NULL sk_application before strdup().
	 */
	{
		struct sshkey from, to;

		memset(&from, 0, sizeof(from));
		memset(&to, 0, sizeof(to));
		from.type = KEY_ED25519_SK;
		to.type = KEY_ED25519_SK;
		ASSERT_PTR_EQ(from.sk_application, NULL);
		ASSERT_INT_EQ(sshkey_copy_public_sk(&from, &to),
		    SSH_ERR_INVALID_ARGUMENT);
	}
	TEST_DONE();
#endif /* WITH_RUST_CRYPTO */

#ifdef WITH_OPENSSL
	TEST_START("certify key MLDSA87-P384");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa87_p384_1.pub"), &k1, NULL), 0);
	k2 = get_private("mldsa87_p384_2");
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_PTR_NE(k1->cert, NULL);
	k1->cert->type = SSH2_CERT_TYPE_USER;
	k1->cert->serial = 1234;
	k1->cert->key_id = strdup("estragon");
	ASSERT_PTR_NE(k1->cert->key_id, NULL);
	k1->cert->principals = calloc(4, sizeof(*k1->cert->principals));
	ASSERT_PTR_NE(k1->cert->principals, NULL);
	k1->cert->principals[0] = strdup("estragon");
	k1->cert->principals[1] = strdup("vladimir");
	k1->cert->principals[2] = strdup("pozzo");
	k1->cert->principals[3] = strdup("lucky");
	ASSERT_PTR_NE(k1->cert->principals[0], NULL);
	ASSERT_PTR_NE(k1->cert->principals[1], NULL);
	ASSERT_PTR_NE(k1->cert->principals[2], NULL);
	ASSERT_PTR_NE(k1->cert->principals[3], NULL);
	k1->cert->nprincipals = 4;
	k1->cert->valid_after = 0;
	k1->cert->valid_before = (uint64_t)-1;
	sshbuf_free(k1->cert->critical);
	k1->cert->critical = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->critical, NULL);
	sshbuf_free(k1->cert->extensions);
	k1->cert->extensions = sshbuf_new();
	ASSERT_PTR_NE(k1->cert->extensions, NULL);
	put_opt(k1->cert->critical, "force-command", "/usr/bin/true");
	put_opt(k1->cert->critical, "source-address", "127.0.0.1");
	put_opt(k1->cert->extensions, "permit-X11-forwarding", NULL);
	put_opt(k1->cert->extensions, "permit-agent-forwarding", NULL);
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1->cert->signature_key), 0);
	ASSERT_INT_EQ(sshkey_certify(k1, k2, NULL, NULL, NULL), 0);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k3), 0);
	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	k1 = k2 = k3 = NULL;
	sshbuf_free(b);
	b = NULL;
	TEST_DONE();

	TEST_START("sign and verify RSA");
	k1 = get_private("rsa_1");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("rsa_2.pub"), &k2,
	    NULL), 0);
	signature_tests(k1, k2, "ssh-rsa");
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("sign and verify RSA-SHA256");
	k1 = get_private("rsa_1");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("rsa_2.pub"), &k2,
	    NULL), 0);
	signature_tests(k1, k2, "rsa-sha2-256");
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("sign and verify RSA-SHA512");
	k1 = get_private("rsa_1");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("rsa_2.pub"), &k2,
	    NULL), 0);
	signature_tests(k1, k2, "rsa-sha2-512");
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();


	TEST_START("sign and verify ECDSA");
	k1 = get_private("ecdsa_1");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa_2.pub"), &k2,
	    NULL), 0);
	signature_tests(k1, k2, NULL);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();
#endif /* WITH_OPENSSL */

	TEST_START("sign and verify ED25519");
	k1 = get_private("ed25519_1");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_2.pub"), &k2,
	    NULL), 0);
	signature_tests(k1, k2, NULL);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("sign and verify MLDSA44-ED25519");
	k1 = get_private("mldsa44_ed25519_1");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa44_ed25519_2.pub"), &k2, NULL), 0);
	signature_tests(k1, k2, NULL);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

#ifdef WITH_OPENSSL
	TEST_START("sign and verify MLDSA87-P384");
	k1 = get_private("mldsa87_p384_1");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa87_p384_2.pub"), &k2, NULL), 0);
	signature_tests(k1, k2, NULL);
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();

	TEST_START("nested certificate");
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("rsa_1"), &k1), 0);
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("rsa_1.pub"), &k2,
	    NULL), 0);
	k3 = get_private("rsa_1");
	build_cert(b, k2, "ssh-rsa-cert-v01@openssh.com", k3, k1, NULL);
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k4),
	    SSH_ERR_KEY_CERT_INVALID_SIGN_KEY);
	ASSERT_PTR_EQ(k4, NULL);
	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	k1 = k2 = k3 = NULL;
	sshbuf_free(b);
	TEST_DONE();

	TEST_START("RSA length check on certificate CA key");
	/* non-RSA key certified by a 3072 bit RSA CA */
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_1.pub"),
	    &k1, NULL), 0);
	k2 = get_private("rsa_1");
	ASSERT_INT_EQ(sshkey_check_rsa_length(k2, 3072), 0);
	ASSERT_INT_EQ(sshkey_check_rsa_length(k2, 4096), SSH_ERR_KEY_LENGTH);
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_PTR_NE(k1->cert, NULL);
	k1->cert->type = SSH2_CERT_TYPE_USER;
	k1->cert->serial = 1234;
	k1->cert->valid_after = 0;
	k1->cert->valid_before = (uint64_t)-1;
	ASSERT_INT_EQ(sshkey_from_private(k2, &k1->cert->signature_key), 0);
	ASSERT_INT_EQ(sshkey_certify(k1, k2, NULL, NULL, NULL), 0);
	b = sshbuf_new();
	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshkey_putb(k1, b), 0);
	ASSERT_INT_EQ(sshkey_from_blob(sshbuf_ptr(b), sshbuf_len(b), &k3), 0);
	ASSERT_INT_EQ(sshkey_check_rsa_length(k3, 0), 0);
	ASSERT_INT_EQ(sshkey_check_rsa_length(k3, 3072), 0);
	ASSERT_INT_EQ(sshkey_check_rsa_length(k3, 4096), SSH_ERR_KEY_LENGTH);
	sshkey_free(k1);
	sshkey_free(k2);
	sshkey_free(k3);
	k1 = k2 = k3 = NULL;
	sshbuf_free(b);
	TEST_DONE();

#ifdef ENABLE_SK
	TEST_START("ECDSA384-SK properties and helpers");
	k1 = sshkey_new(KEY_ECDSA_P384_SK);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(sshkey_is_sk(k1), 1);
	ASSERT_INT_EQ(sshkey_type_plain(k1->type), KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_INT_EQ(k1->type, KEY_ECDSA_P384_SK_CERT);
	ASSERT_INT_EQ(sshkey_is_sk(k1), 1);
	ASSERT_INT_EQ(sshkey_type_plain(k1->type), KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(sshkey_drop_cert(k1), 0);
	ASSERT_INT_EQ(k1->type, KEY_ECDSA_P384_SK);
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_INT_EQ(sshkey_type_from_name(
	    "sk-ecdsa-sha2-nistp384@openssh.com"), KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(sshkey_type_from_name(
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"),
	    KEY_ECDSA_P384_SK_CERT);
	ASSERT_INT_EQ(sshkey_type_from_shortname("ecdsa384-sk"),
	    KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa384_sk1.pub"),
	    &k1, NULL), 0);
	ASSERT_U_INT_EQ(sshkey_size(k1), 384);
	ASSERT_INT_EQ(sshkey_is_sk(k1), 1);
	ASSERT_STRING_EQ(sshkey_type(k1), "ECDSA384-SK");
	ASSERT_STRING_EQ(sshkey_ssh_name(k1),
	    "sk-ecdsa-sha2-nistp384@openssh.com");
	ASSERT_STRING_EQ(sshkey_ssh_name_plain(k1),
	    "sk-ecdsa-sha2-nistp384@openssh.com");
	ASSERT_INT_EQ(sshkey_to_certified(k1), 0);
	ASSERT_U_INT_EQ(sshkey_size(k1), 384);
	ASSERT_INT_EQ(sshkey_is_sk(k1), 1);
	ASSERT_STRING_EQ(sshkey_type(k1), "ECDSA384-SK-CERT");
	ASSERT_STRING_EQ(sshkey_ssh_name(k1),
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com");
	ASSERT_STRING_EQ(sshkey_ssh_name_plain(k1),
	    "sk-ecdsa-sha2-nistp384@openssh.com");
	ASSERT_INT_EQ(sshkey_drop_cert(k1), 0);
	ASSERT_U_INT_EQ(sshkey_size(k1), 384);
	ASSERT_STRING_EQ(sshkey_type(k1), "ECDSA384-SK");
	sshkey_free(k1);
	k1 = NULL;
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384@openssh.com",
	    "sk-ecdsa-sha2-nistp384@openssh.com"), 1);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"), 1);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384@openssh.com",
	    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"), 0);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384@openssh.com",
	    "sk-ecdsa-sha2-nistp256@openssh.com"), 0);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384@openssh.com",
	    "webauthn-sk-ecdsa-sha2-nistp384@openssh.com"), 1);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
	    "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"), 1);
	ASSERT_INT_EQ(sshkey_match_keyname_to_sigalgs(
	    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
	    "webauthn-sk-ecdsa-sha2-nistp384@openssh.com"), 0);
	ASSERT_STRING_EQ(sshkey_sigalg_by_name(
	    "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"),
	    "webauthn-sk-ecdsa-sha2-nistp384@openssh.com");
	ASSERT_STRING_EQ(sshkey_sigalg_by_name(
	    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"),
	    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com");
	TEST_DONE();

	TEST_START("ECDSA384-SK verify rejects wrong algorithm");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa384_sk1.pub"),
	    &k1, NULL), 0);
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa_sk1.pub"),
	    &k2, NULL), 0);
	{
		struct sshbuf *sb, *inner;
		u_char zeros[32];
		const char * const bad_p384[] = {
			"sk-ecdsa-sha2-nistp256@openssh.com",
			"webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
			"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		};
		size_t i;

		memset(zeros, 0, sizeof(zeros));
		inner = sshbuf_new();
		ASSERT_PTR_NE(inner, NULL);
		ASSERT_INT_EQ(sshbuf_put_string(inner, "\x01", 1), 0);
		ASSERT_INT_EQ(sshbuf_put_string(inner, "\x01", 1), 0);

		for (i = 0; i < sizeof(bad_p384) / sizeof(bad_p384[0]); i++) {
			sb = sshbuf_new();
			ASSERT_PTR_NE(sb, NULL);
			ASSERT_INT_EQ(sshbuf_put_cstring(sb, bad_p384[i]), 0);
			ASSERT_INT_EQ(sshbuf_put_stringb(sb, inner), 0);
			ASSERT_INT_EQ(sshbuf_put_u8(sb, 0x01), 0);
			ASSERT_INT_EQ(sshbuf_put_u32(sb, 1), 0);
			if (strncmp(bad_p384[i], "webauthn-", 9) == 0) {
				ASSERT_INT_EQ(sshbuf_put_cstring(sb,
				    "https://example.com"), 0);
				ASSERT_INT_EQ(sshbuf_put_cstring(sb, "{}"), 0);
				ASSERT_INT_EQ(sshbuf_put_string(sb, "", 0), 0);
			}
			ASSERT_INT_EQ(sshkey_verify(k1, sshbuf_ptr(sb),
			    sshbuf_len(sb), zeros, sizeof(zeros), NULL, 0, NULL),
			    SSH_ERR_INVALID_FORMAT);
			sshbuf_free(sb);
		}

		sb = sshbuf_new();
		ASSERT_PTR_NE(sb, NULL);
		ASSERT_INT_EQ(sshbuf_put_cstring(sb,
		    "sk-ecdsa-sha2-nistp384@openssh.com"), 0);
		ASSERT_INT_EQ(sshbuf_put_stringb(sb, inner), 0);
		ASSERT_INT_EQ(sshbuf_put_u8(sb, 0x01), 0);
		ASSERT_INT_EQ(sshbuf_put_u32(sb, 1), 0);
		ASSERT_INT_EQ(sshkey_verify(k2, sshbuf_ptr(sb), sshbuf_len(sb),
		    zeros, sizeof(zeros), NULL, 0, NULL),
		    SSH_ERR_INVALID_FORMAT);
		ASSERT_INT_NE(sshkey_verify(k1, sshbuf_ptr(sb), sshbuf_len(sb),
		    zeros, sizeof(zeros),
		    "sk-ecdsa-sha2-nistp256@openssh.com", 0, NULL), 0);
		sshbuf_free(sb);
		sshbuf_free(inner);
	}
	sshkey_free(k1);
	sshkey_free(k2);
	k1 = k2 = NULL;
	TEST_DONE();
#endif /* ENABLE_SK */
#endif /* WITH_OPENSSL */
}

void
sshkey_benchmarks(void)
{
	struct sshkey *k = NULL;

#ifdef WITH_OPENSSL
	BENCH_START("generate RSA-3072");
	TEST_START("generate KEY_RSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 3072, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

	BENCH_START("generate RSA-4096");
	TEST_START("generate KEY_RSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_RSA, 4096, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

	BENCH_START("generate ECDSA-256");
	TEST_START("generate KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 256, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

	BENCH_START("generate ECDSA-384");
	TEST_START("generate KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 384, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

	BENCH_START("generate ECDSA-521");
	TEST_START("generate KEY_ECDSA");
	ASSERT_INT_EQ(sshkey_generate(KEY_ECDSA, 521, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");
#endif /* WITH_OPENSSL */

	BENCH_START("generate ED25519");
	TEST_START("generate KEY_ED25519");
	ASSERT_INT_EQ(sshkey_generate(KEY_ED25519, 256, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

	BENCH_START("generate MLDSA44-ED25519");
	TEST_START("generate KEY_MLDSA44_ED25519");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA44_ED25519, 256, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");

#ifdef WITH_OPENSSL
	BENCH_START("generate MLDSA87-P384");
	TEST_START("generate KEY_MLDSA87_P384");
	ASSERT_INT_EQ(sshkey_generate(KEY_MLDSA87_P384, 0, &k), 0);
	ASSERT_PTR_NE(k, NULL);
	sshkey_free(k);
	k = NULL;
	TEST_DONE();
	BENCH_FINISH("keys");
#endif /* WITH_OPENSSL */

#ifdef WITH_OPENSSL
	/* sign */
	signature_benchmark("RSA-3072/SHA1", KEY_RSA, 3072, "ssh-rsa", 0);
	signature_benchmark("RSA-3072/SHA256", KEY_RSA, 3072, "rsa-sha2-256", 0);
	signature_benchmark("RSA-3072/SHA512", KEY_RSA, 3072, "rsa-sha2-512", 0);
	signature_benchmark("RSA-4096/SHA1", KEY_RSA, 4096, "ssh-rsa", 0);
	signature_benchmark("RSA-4096/SHA256", KEY_RSA, 4096, "rsa-sha2-256", 0);
	signature_benchmark("RSA-4096/SHA512", KEY_RSA, 4096, "rsa-sha2-512", 0);
	signature_benchmark("ECDSA-256", KEY_ECDSA, 256, NULL, 0);
	signature_benchmark("ECDSA-384", KEY_ECDSA, 384, NULL, 0);
	signature_benchmark("ECDSA-521", KEY_ECDSA, 521, NULL, 0);
	signature_benchmark("ED25519", KEY_ED25519, 0, NULL, 0);
	signature_benchmark("MLDSA44-ED25519", KEY_MLDSA44_ED25519, 0, NULL, 0);
	signature_benchmark("MLDSA87-P384", KEY_MLDSA87_P384, 0, NULL, 0);

	/* verify */
	signature_benchmark("RSA-3072/SHA1", KEY_RSA, 3072, "ssh-rsa", 1);
	signature_benchmark("RSA-3072/SHA256", KEY_RSA, 3072, "rsa-sha2-256", 1);
	signature_benchmark("RSA-3072/SHA512", KEY_RSA, 3072, "rsa-sha2-512", 1);
	signature_benchmark("RSA-4096/SHA1", KEY_RSA, 4096, "ssh-rsa", 1);
	signature_benchmark("RSA-4096/SHA256", KEY_RSA, 4096, "rsa-sha2-256", 1);
	signature_benchmark("RSA-4096/SHA512", KEY_RSA, 4096, "rsa-sha2-512", 1);
	signature_benchmark("ECDSA-256", KEY_ECDSA, 256, NULL, 1);
	signature_benchmark("ECDSA-384", KEY_ECDSA, 384, NULL, 1);
	signature_benchmark("ECDSA-521", KEY_ECDSA, 521, NULL, 1);
	signature_benchmark("MLDSA87-P384", KEY_MLDSA87_P384, 0, NULL, 1);
#endif /* WITH_OPENSSL */
	signature_benchmark("ED25519", KEY_ED25519, 0, NULL, 1);
	signature_benchmark("MLDSA44-ED25519", KEY_MLDSA44_ED25519, 0, NULL, 1);
}
